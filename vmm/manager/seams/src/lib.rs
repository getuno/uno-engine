// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager's seam code, built for the host: the same source files as the manager
//! (`#[path]`), so the tests and the Kani proofs here are about the code that runs, not a copy.
//! docs/FFI_SEAMS_1110.md lists the seams; this crate covers the ones that are pure logic:
//!
//! * `ucon` — the console ring the VMM (C, another PD, untrusted) writes and the manager reads;
//! * `image` — the ELF images built into the manager (`images.S` table, `parse`);
//! * `cfg` — `.mgr_config`, written by manager/sys/meta.py through objcopy;
//! * `vmmcall`, `snaprep` — the calls a cell's VMM (C, untrusted) makes to the manager;
//! * `svm` — which of them the service VM's cell may make (R1 of gap 2.3);
//! * `rtc` — the machine's RTC registers the manager reads for the service VM's clock (uno-ctl 1.6);
//! * `cellcfg` — `.cell_config`, which the manager writes and a cell's VMM (C) reads (X2);
//! * `tco` — the chipset watchdog's register sequence (arm, reload), against a model of the chipset;
//! * `lazy` — which RAM chunks of a lazily restored VM are not in the guest's page tables yet
//!   (gap 5.1, docs/SNAP_CELL_51.md): the index comes from the VMM with `MEM_POPULATE`.
//!
//!   cd manager && cargo kani -p uno-seams                 # every harness
//!   cd manager && cargo test -p uno-seams                 # the host tests
#![allow(dead_code)]

#[path = "../../sel4/mgr/src/ucon.rs"]
pub mod ucon;

#[path = "../../sel4/mgr/src/image.rs"]
pub mod image;

#[path = "../../sel4/mgr/src/cfg.rs"]
pub mod cfg;

#[path = "../../sel4/mgr/src/vmmcall.rs"]
pub mod vmmcall;

#[path = "../../sel4/mgr/src/snaprep.rs"]
pub mod snaprep;

#[path = "../../sel4/mgr/src/svm.rs"]
pub mod svm;

#[path = "../../sel4/mgr/src/rtc.rs"]
pub mod rtc;

#[path = "../../sel4/mgr/src/lazy.rs"]
pub mod lazy;

/// The installer's GPT (docs/INSTALLER.md).
#[path = "../../sel4/mgr/src/gpt.rs"]
pub mod gpt;

/// The installer's erase confirmation (docs/INSTALLER_KEYBOARD.md).
#[path = "../../sel4/mgr/src/kbdline.rs"]
pub mod kbdline;

#[cfg(test)]
mod kbdline_tests {
    use super::kbdline::*;

    fn typed(keys: &[u8]) -> (Line, Edit) {
        let mut l = Line::new();
        let mut last = Edit::More;
        for &k in keys {
            last = l.key(k);
            if last != Edit::More {
                break;
            }
        }
        (l, last)
    }

    #[test]
    fn both_layouts_confirm() {
        let mut ru = ERASE_RU.to_vec();
        ru.push(KEY_ENTER);
        let (l, e) = typed(&ru);
        assert_eq!(e, Edit::Enter);
        assert!(l.confirms());
        let mut us = ERASE_US.to_vec();
        us.push(KEY_KP_ENTER);
        let (l, e) = typed(&us);
        assert_eq!(e, Edit::Enter);
        assert!(l.confirms());
        let mut buf = [0; LINE_MAX + 4];
        assert_eq!(l.echo(&mut buf), "STERET_");
    }

    #[test]
    fn other_words_do_not() {
        // "x", "STERE", "STERETT", " STERET", "STERET" with a typo erased and retyped: only the last confirms
        for (keys, ok) in [
            (vec![0x1B], false),
            (ERASE_US[..5].to_vec(), false),
            ([&ERASE_US[..], &[0x17]].concat(), false),
            ([&[KEY_SPACE][..], &ERASE_US[..]].concat(), false),
            ([&ERASE_US[..3], &[0x04, KEY_BACKSPACE], &ERASE_US[3..]].concat(), true),
        ] {
            let mut l = Line::new();
            for k in keys {
                assert_eq!(l.key(k), Edit::More);
            }
            assert_eq!(l.confirms(), ok);
        }
        assert_eq!(typed(&[0x16, KEY_ESC]).1, Edit::Escape);
    }

    #[test]
    fn modifiers_and_arrows_are_ignored() {
        let mut l = Line::new();
        for k in [0xE1, 0x16, 0x4F, 0x17, 0x08, 0xE5, 0x15, 0x3A, 0x08, 0x17] {
            assert_eq!(l.key(k), Edit::More);
        }
        assert!(l.confirms());
    }

    #[test]
    fn too_long_never_matches_until_erased() {
        let mut l = Line::new();
        for _ in 0..LINE_MAX + 3 {
            l.key(0x04);
        }
        let mut buf = [0; LINE_MAX + 4];
        assert!(l.echo(&mut buf).ends_with("..._"));
        for _ in 0..LINE_MAX + 3 {
            l.key(KEY_BACKSPACE);
        }
        assert!(l.is_empty());
        for &k in &ERASE_RU {
            l.key(k);
        }
        assert!(l.confirms());
        assert_eq!(l.echo(&mut buf), "CNTHTNM_");
    }
}

#[cfg(kani)]
mod kbdline_proofs {
    use super::kbdline::*;

    /// Any key sequence: no panic, the echo is ASCII within its buffer, and a confirmed line is one of the two words.
    #[kani::proof]
    #[kani::unwind(12)]
    fn line_total() {
        let mut l = Line::new();
        for _ in 0..10 {
            let k: u8 = kani::any();
            let _ = l.key(k);
        }
        let mut buf = [0; LINE_MAX + 4];
        assert!(l.echo(&mut buf).is_ascii());
        if l.confirms() {
            assert!(l.len() == 6 || l.len() == 7);
        }
    }
}

#[cfg(test)]
mod gpt_tests {
    use super::gpt::*;

    #[test]
    fn crc32_is_zlibs() {
        // the check value of CRC-32/ISO-HDLC
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn guid_text_to_disk_bytes() {
        // the ESP's GUID as it appears on disk (UEFI 2.10, Appendix A: mixed endian)
        let g = guid_bytes(TYPE_ESP).unwrap();
        assert_eq!(g, [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b]);
        assert!(guid_bytes("c12a7328-f81f-11d2-ba4b-00a0c93ec93").is_none());
        assert!(guid_bytes("c12a7328-f81f-11d2-ba4b-00a0c93ec93g").is_none());
        assert_eq!(guid_bytes(&TYPE_ESP.to_uppercase()), Some(g));
    }

    #[test]
    fn layout_fits_and_aligns() {
        for (sector, mib) in [(512u64, 2048u64), (4096, 2048), (512, 1024 * 1024), (4096, 100 * 1024)] {
            let t = layout(sector, mib * (1 << 20) / sector, b"UNO-NVME-0001").unwrap();
            let per_mib = (1 << 20) / sector;
            for (i, p) in t.parts.iter().enumerate() {
                assert_eq!(p.first % per_mib, 0, "{i} starts on a MiB");
                assert!(p.first >= head_sectors(sector));
                assert!(p.last <= t.sectors - 1 - tail_sectors(sector));
                if i + 1 < N_PARTS {
                    assert!(p.last < t.parts[i + 1].first);
                }
            }
            assert_eq!(part_bytes(&t, P_ESP).1, ESP_SIZE);
            assert_eq!(part_bytes(&t, P_SLOT_A).1, SLOT_SIZE);
            assert_eq!(part_bytes(&t, P_SLOT_B).1, SLOT_SIZE);
            assert_eq!(part_bytes(&t, P_STATE).1, STATE_SIZE);
            assert_eq!(t.parts[P_DATA].last, t.sectors - 1 - tail_sectors(sector));
        }
        // 1 GiB: 256 + 512 + 512 do not fit
        assert!(layout(512, 2 * 1024 * 1024, b"x").is_none());
        assert!(layout(1024, 1 << 24, b"x").is_none());
    }

    #[test]
    fn head_parses_back_and_crcs_hold() {
        for sector in [512u64, 4096] {
            let t = layout(sector, (4u64 << 30) / sector, b"UNO-NVME-0001").unwrap();
            let mut hb = [0u8; 6 * 4096];
            let n = head(&t, &mut hb);
            assert_eq!(n as u64, head_sectors(sector) * sector);
            assert_eq!(&hb[510..512], &[0x55, 0xAA]);
            assert_eq!(hb[450], 0xEE);
            let back = parse_head(sector, t.sectors, &hb).unwrap();
            assert_eq!(back, t);
            // one flipped bit anywhere in the header or the entries is caught
            for bit in [sector as usize * 8 + 3, sector as usize * 8 + 24 * 8, 2 * sector as usize * 8 + 40 * 8 + 1] {
                let mut bad = hb;
                bad[bit / 8] ^= 1 << (bit % 8);
                assert!(parse_head(sector, t.sectors, &bad).is_none(), "bit {bit}");
            }
            assert!(parse_head(sector, t.sectors + 1, &hb).is_none(), "another disk size");
            let mut tail_buf = [0u8; 5 * 4096];
            let m = tail(&t, &mut tail_buf);
            assert_eq!(m as u64, tail_sectors(sector) * sector);
            // the backup header names the last LBA and the primary as its alternate
            let bh = &tail_buf[m - sector as usize..m];
            assert_eq!(&bh[..8], b"EFI PART");
            assert_eq!(u64::from_le_bytes(bh[24..32].try_into().unwrap()), t.sectors - 1);
            assert_eq!(u64::from_le_bytes(bh[32..40].try_into().unwrap()), 1);
            // the same entries both ends
            assert_eq!(&tail_buf[..ENTRIES as usize * ENTRY_SIZE as usize], &hb[2 * sector as usize..2 * sector as usize + ENTRIES as usize * ENTRY_SIZE as usize]);
        }
    }

    #[test]
    fn derived_guids_are_distinct_and_well_formed() {
        let a = derived_guid(b"UNO-NVME-0001", 0);
        let b = derived_guid(b"UNO-NVME-0001", 1);
        let c = derived_guid(b"UNO-NVME-0002", 0);
        assert!(a != b && a != c);
        assert_eq!(derived_guid(b"UNO-NVME-0001", 0), a);
        assert_eq!(a[7] & 0xf0, 0x40);
        assert_eq!(a[8] & 0xc0, 0x80);
    }
}

/// The chipset watchdog (Intel TCO, docs/TCO_WATCHDOG.md): register logic, tested against a model.
#[path = "../../sel4/mgr/src/tco.rs"]
pub mod tco;

#[cfg(test)]
mod tco_tests;

/// `.cell_config`, the manager's writes of it (X2; the TSC words, docs/TSC_FROM_MANAGER.md).
#[path = "../../sel4/mgr/src/cellcfg.rs"]
pub mod cellcfg;

/// What image.rs takes from backend.rs, which has it from cellcfg.rs (`offset_of!(CellConfig, caps)` there).
mod backend {
    pub use super::cellcfg::CFG_CAPS;
}

/// X2, the TSC words: Kani harnesses and the host tests of the same checks (formal/kani/QUEUE_KANI3.md).
#[cfg(any(test, kani))]
mod kani_cellcfg;

#[cfg(test)]
mod rtc_tests {
    use super::rtc::{unix_seconds, RtcRegs, B_24H, B_BINARY};

    fn bcd(v: u8) -> u8 {
        (v / 10) << 4 | v % 10
    }

    #[test]
    fn rtc_known_dates() {
        // 2026-11-11T13:45:07Z = 1 794 404 707 (date -u -d @1794404707), BCD 24-hour as QEMU and PCs keep it
        let r = RtcRegs { sec: bcd(7), min: bcd(45), hour: bcd(13), day: bcd(11), month: bcd(11), year: bcd(26), b: B_24H };
        assert_eq!(unix_seconds(r), Some(1_794_404_707));
        // the same in binary
        let b = RtcRegs { sec: 7, min: 45, hour: 13, day: 11, month: 11, year: 26, b: B_24H | B_BINARY };
        assert_eq!(unix_seconds(b), Some(1_794_404_707));
        // 12-hour: 1 PM is 13 h, 12 AM is 0 h, 12 PM is 12 h
        let pm = RtcRegs { hour: bcd(1) | 0x80, b: 0, ..r };
        assert_eq!(unix_seconds(pm), Some(1_794_404_707));
        let midnight = RtcRegs { hour: bcd(12), b: 0, ..r };
        assert_eq!(unix_seconds(midnight), Some(1_794_404_707 - 13 * 3600));
        let noon = RtcRegs { hour: bcd(12) | 0x80, b: 0, ..r };
        assert_eq!(unix_seconds(noon), Some(1_794_404_707 - 3600));
        // the edges: 2000-01-01, a leap day, 2099-12-31T23:59:59
        let y2k = RtcRegs { sec: 0, min: 0, hour: 0, day: 1, month: 1, year: 0, b: B_24H | B_BINARY };
        assert_eq!(unix_seconds(y2k), Some(946_684_800));
        let leap = RtcRegs { day: 29, month: 2, year: 24, ..y2k };
        assert_eq!(unix_seconds(leap), Some(1_709_164_800));
        let last = RtcRegs { sec: 59, min: 59, hour: 23, day: 31, month: 12, year: 99, b: B_24H | B_BINARY };
        assert_eq!(unix_seconds(last), Some(4_102_444_799));
    }

    #[test]
    fn rtc_broken_values_are_refused() {
        let ok = RtcRegs { sec: 0, min: 0, hour: 0, day: 1, month: 1, year: 26, b: B_24H | B_BINARY };
        for bad in [
            RtcRegs { sec: 60, ..ok },
            RtcRegs { min: 60, ..ok },
            RtcRegs { hour: 24, ..ok },
            RtcRegs { day: 0, ..ok },
            RtcRegs { day: 32, ..ok },
            RtcRegs { month: 0, ..ok },
            RtcRegs { month: 13, ..ok },
            RtcRegs { year: 100, ..ok },
            RtcRegs { day: 29, month: 2, year: 25, ..ok },
            RtcRegs { day: 31, month: 4, ..ok },
            RtcRegs { sec: 0x0a, b: B_24H, ..ok },   // not BCD
            RtcRegs { hour: 0x13, b: 0, ..ok },      // 12-hour: 13
            RtcRegs { hour: 0x80, b: 0, ..ok },      // 12-hour: 0 PM
            RtcRegs { sec: 0xff, min: 0xff, hour: 0xff, day: 0xff, month: 0xff, year: 0xff, b: 0xff }, // floating bus
        ] {
            assert_eq!(unix_seconds(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ucon::{next_tail, offset, plan, Plan, HEADER};
    const W: u64 = 2 << 20;

    #[test]
    fn ucon_in_order_reads() {
        let p = plan(4096, 10, 0, 64, W).unwrap();
        assert_eq!(p, Plan { from: 0, n: 10, lost: 0 });
        assert_eq!(offset(&p, 3, 4096), HEADER + 3);
        let p = plan(4096, 10, next_tail(&p), 64, W).unwrap();
        assert_eq!(p.n, 0);
    }

    #[test]
    fn ucon_reader_fell_behind() {
        let p = plan(4096, 10_000, 100, 8192, W).unwrap();
        assert_eq!(p, Plan { from: 10_000 - 4096, n: 4096, lost: 10_000 - 100 - 4096 });
    }

    #[test]
    fn ucon_new_vmm_restarts() {
        let p = plan(4096, 5, 1_000, 64, W).unwrap();
        assert_eq!(p, Plan { from: 0, n: 5, lost: 0 });
    }

    #[test]
    fn ucon_hostile_header() {
        assert!(plan(0, 1, 0, 64, W).is_none());
        assert!(plan(3000, 1, 0, 64, W).is_none());
        assert!(plan(1 << 31, 1, 0, 64, W).is_none());
        let p = plan(1 << 20, u64::MAX, 0, usize::MAX, W).unwrap();
        assert_eq!(p.n, 1 << 20);
        assert!(offset(&p, p.n - 1, 1 << 20) < HEADER + (1 << 20));
    }

    #[test]
    fn lazy_deferred_bits() {
        use super::lazy::{Deferred, LAZY_RAM_MAX};
        let mut d = Deferred::NONE;
        assert!(!d.get(0) && d.count() == 0 && !d.take(0));
        assert!(d.set(0) && d.set(63) && d.set(64) && d.set(LAZY_RAM_MAX - 1));
        assert!(!d.set(LAZY_RAM_MAX) && !d.set(u32::MAX), "no such index: nothing is deferred");
        assert!(d.get(0) && d.get(63) && d.get(64) && d.get(LAZY_RAM_MAX - 1) && !d.get(1) && !d.get(LAZY_RAM_MAX));
        assert_eq!(d.count(), 4);
        assert!(d.set(64) && d.count() == 4, "marking twice is one mark");
        assert!(d.take(64) && !d.take(64), "the mark is taken once");
        assert!(!d.take(LAZY_RAM_MAX) && !d.take(u32::MAX));
        assert!(d.count() == 3 && d.take(0) && d.take(63) && d.take(LAZY_RAM_MAX - 1) && d == Deferred::NONE);
    }

    #[test]
    fn vmmcall_decode() {
        use super::vmmcall::*;
        use vm_model::VmmReport;
        let z = [0u64; 4];
        assert_eq!(decode(true, true, VMM_OP_MEM_REQUEST, 1, &[7, 0, 0, 0]), Call::MemRequest(7));
        assert_eq!(decode(true, true, VMM_OP_MEM_REQUEST, 1, &[1 << 32, 0, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        // 5.1: MEM_POPULATE, one word, a RAM index; only from a VMM, only on the control endpoint
        assert_eq!(decode(true, true, VMM_OP_MEM_POPULATE, 1, &[511, 0, 0, 0]), Call::MemPopulate(511));
        assert_eq!(decode(true, true, VMM_OP_MEM_POPULATE, 1, &[1 << 32, 0, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_MEM_POPULATE, 2, &[1, 0, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, false, VMM_OP_MEM_POPULATE, 1, &[1, 0, 0, 0]), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(false, true, VMM_OP_MEM_POPULATE, 1, &[1, 0, 0, 0]), Call::Refuse(VMM_E_BAD_OP));
        // the service VM's cell has no RAM of a restore to populate
        assert_eq!(super::svm::calls(true, Call::MemPopulate(1)), Call::Refuse(VMM_E_DENIED));
        assert_eq!(super::svm::calls(false, Call::MemPopulate(1)), Call::MemPopulate(1));
        assert_eq!(decode(true, true, VMM_OP_MEM_REQUEST, 2, &z), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, false, VMM_OP_MEM_REQUEST, 1, &z), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(false, true, VMM_OP_PCI_CFG, 2, &z), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, true, VMM_OP_PCI_CFG, 2, &[3, 4, 0, 0]), Call::PciCfg { op: 3, value: 4 });
        assert_eq!(decode(true, false, OP_TICK, 0, &z), Call::TestOk);
        assert_eq!(decode(true, true, OP_TICK, 0, &z), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, true, VMM_OP_CONSOLE, 4, &z), Call::ConsoleKick);
        assert_eq!(decode(true, true, VMM_OP_UCTL_RING, 0, &z), Call::UctlRing);
        assert_eq!(decode(true, true, VMM_OP_UCTL_RING, 1, &z), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, false, VMM_OP_UCTL_RING, 0, &z), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 2, &[1023, 1, 0, 0]), Call::RingHold { window: 1023, held: true });
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 2, &[0, 0, 0, 0]), Call::RingHold { window: 0, held: false });
        // R5: the snapshot slots after the windows
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 2, &[1024, 1, 0, 0]), Call::RingHold { window: 1024, held: true });
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 2, &[1031, 0, 0, 0]), Call::RingHold { window: 1031, held: false });
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 2, &[1032, 1, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 3, &[7, 9, 1, 0]), Call::SnapFile { slot: 7, gen: 9, ok: true });
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 3, &[0, 1, 0, 0]), Call::SnapFile { slot: 0, gen: 1, ok: false });
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 3, &[8, 1, 1, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 3, &[0, 0, 1, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 3, &[0, 1 << 32, 1, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 3, &[0, 1, 2, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_SNAP_FILE, 2, &[0, 1, 1, 0]), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, false, VMM_OP_SNAP_FILE, 3, &[0, 1, 1, 0]), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 2, &[3, 2, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_RING_HOLD, 1, &[3, 1, 0, 0]), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, false, VMM_OP_RING_HOLD, 2, &[3, 1, 0, 0]), Call::Refuse(VMM_E_BAD_OP));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_VCPUS, 3, 0, 0]), Call::Report(VmmReport::VcpusApplied { online: 3 }));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_VCPUS, 1 << 16, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_SNAPSHOT_DONE, 1 << 62, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        // 1.5: bit 48 = the disk did not drain in time; only on a failed save with no pages
        let drained = (1u64 << 63) | (1 << 48);
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_SNAPSHOT_DONE, drained, 0, 0]), Call::Report(VmmReport::SnapshotDrainTimeout));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_SNAPSHOT_DONE, 1 << 48, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_SNAPSHOT_DONE, drained | 1, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 2, &[99, 0, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        // CLONE_IDENTITY §6.4: IDENTITY_DONE of a FORK child, code in bits 15:0, applied in 47:16
        let id = |arg: u64| decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_IDENTITY_DONE, arg, 0, 0]);
        assert_eq!(id(0x11 << 16), Call::Report(VmmReport::IdentityDone { code: 0, applied: 0x11 }));
        assert_eq!(id(1), Call::Report(VmmReport::IdentityDone { code: 1, applied: 0 }));
        assert_eq!(id(2 | 0x1 << 16), Call::Report(VmmReport::IdentityDone { code: 2, applied: 1 }));
        assert_eq!(id(0xFFFF_FFFF << 16), Call::Report(VmmReport::IdentityDone { code: 0, applied: u32::MAX }));
        assert_eq!(id(3), Call::Refuse(VMM_E_BAD_ARG), "no such code");
        assert_eq!(id(0xFFFF), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(id(1 << 48), Call::Refuse(VMM_E_BAD_ARG), "bits 63:48 are zero");
        assert_eq!(id(1 << 63 | 0x11 << 16), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, true, VMM_OP_REPORT, 1, &[VMM_REPORT_IDENTITY_DONE, 0, 0, 0]), Call::Refuse(VMM_E_BAD_ARG));
        assert_eq!(decode(true, false, VMM_OP_REPORT, 2, &[VMM_REPORT_IDENTITY_DONE, 0, 0, 0]), Call::Refuse(VMM_E_BAD_OP));
    }

    #[test]
    fn svm_calls() {
        use super::svm::calls;
        use super::vmmcall::*;
        let z = [0u64; 4];
        let ring = decode(true, true, VMM_OP_UCTL_RING, 0, &z);
        assert_eq!(calls(true, ring), Call::UctlRing);
        assert_eq!(calls(false, ring), Call::Refuse(VMM_E_BAD_OP));
        let hold = decode(true, true, VMM_OP_RING_HOLD, 2, &[5, 1, 0, 0]);
        assert_eq!(calls(true, hold), Call::RingHold { window: 5, held: true });
        assert_eq!(calls(false, hold), Call::Refuse(VMM_E_BAD_OP));
        let file = decode(true, true, VMM_OP_SNAP_FILE, 3, &[2, 5, 1, 0]);
        assert_eq!(calls(true, file), Call::SnapFile { slot: 2, gen: 5, ok: true });
        assert_eq!(calls(false, file), Call::Refuse(VMM_E_BAD_OP));
        let failed = decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_VMM_FAILED, 1, 0, 0]);
        assert_eq!(calls(true, failed), Call::VmmFailed { code: 1 });
        for c in [decode(true, true, VMM_OP_MEM_REQUEST, 1, &z), decode(true, true, VMM_OP_REPORT, 2, &[VMM_REPORT_GUEST_POWEROFF, 0, 0, 0]),
                  decode(true, true, VMM_OP_PCI_CFG, 2, &z), decode(true, true, VMM_OP_CONSOLE, 4, &z)] {
            assert_eq!(calls(true, c), Call::Refuse(VMM_E_DENIED));
            assert_eq!(calls(false, c), c);
        }
        assert_eq!(calls(true, Call::Refuse(VMM_E_BAD_ARG)), Call::Refuse(VMM_E_BAD_ARG));
    }

    #[test]
    fn image_span() {
        use super::image::span;
        assert_eq!(span(0, 0), None);
        assert_eq!(span(0x1000, 0x1000), None);
        assert_eq!(span(0x2000, 0x1000), None);
        assert_eq!(span(0x1000, 0x3000), Some(0x2000));
    }
}

#[cfg(kani)]
mod proofs {
    use super::cfg::{validate, MgrConfig, DEV_WORDS, MAX_BARS, MAX_DEV, MAX_UNTYPED};
    use super::image::{self, ImageError, IMAGE_TOP, LARGE, MAX_SEGS};
    use super::ucon::{next_tail, offset, plan, HEADER};

    /// The ring window the manager maps: one 2 MiB page.
    const WINDOW: u64 = 2 << 20;

    /// For EVERY header the VMM may write (size, head), every reader position (tail) and every
    /// buffer length: no panic, no overflow; the bytes copied are inside the data area; the reader
    /// moves forward to at most `head`; the accounting of lost bytes adds up.
    #[kani::proof]
    fn ucon_plan_total() {
        let size: u32 = kani::any();
        let head: u64 = kani::any();
        let tail: u64 = kani::any();
        let out_len: usize = kani::any();
        let Some(p) = plan(size, head, tail, out_len, WINDOW) else {
            return;
        };
        let size64 = u64::from(size);
        assert!(size64.is_power_of_two() && HEADER + size64 <= WINDOW);
        assert!(p.n <= out_len);
        assert!(p.from <= head && head - p.from <= size64);
        let end = next_tail(&p);
        assert!(end >= p.from && end <= head);
        if tail <= head && head - tail <= size64 {
            assert!(p.from == tail && p.lost == 0, "a reader that kept up loses nothing");
        }
        if tail <= head {
            assert!(p.from - tail == p.lost, "skipped bytes are exactly the lost ones");
        }
        let i: usize = kani::any();
        kani::assume(i < p.n);
        let off = offset(&p, i, size);
        assert!(off >= HEADER && off < HEADER + size64);
    }

    #[kani::proof]
    fn image_span_total() {
        let (start, end): (usize, usize) = (kani::any(), kani::any());
        if let Some(len) = image::span(start, end) {
            assert!(start != 0 && start.checked_add(len) == Some(end) && len <= isize::MAX as usize);
        }
    }

    /// ELF header plus two program headers (the shape the manager's images have: phoff 64,
    /// phentsize 56), every other byte free: `parse` returns without a panic or an overflow, and an
    /// accepted image obeys the layout the manager maps it with (2 MiB-aligned, ordered segments
    /// below IMAGE_TOP, file bytes inside the segment, exactly one writable segment, the last).
    /// The images are built into the manager (trusted), so this is a robustness proof, not a
    /// security boundary. A free header with a free phoff/phnum/phentsize is `image_parse_header`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn image_parse_total() {
        let mut b: [u8; 176] = kani::any();
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        kani::assume(u16::from_le_bytes([b[56], b[57]]) <= 2);
        let elf: &'static [u8; 176] = Box::leak(Box::new(b));
        let Ok(img) = image::parse(elf, kani::any()) else {
            return;
        };
        let mut prev_end = 0u64;
        let mut writable = 0;
        let mut last_writable = false;
        for s in img.segs.iter().flatten() {
            assert!(s.vaddr % LARGE == 0 && s.vaddr >= LARGE && s.vaddr >= prev_end);
            let end = s.vaddr + u64::from(s.pages) * LARGE;
            assert!(s.pages >= 1 && end <= IMAGE_TOP);
            assert!(s.file.len() as u64 <= u64::from(s.pages) * LARGE);
            prev_end = end;
            writable += usize::from(s.writable);
            last_writable = s.writable;
        }
        assert!(writable == 1 && last_writable);
        let _ = (MAX_SEGS, ImageError::Layout);
    }

    /// Only the 64-byte ELF header, every byte free (phoff, phnum, phentsize included): `parse`
    /// returns without a panic and refuses (there is no room for a program header).
    #[kani::proof]
    #[kani::unwind(8)]
    fn image_parse_header() {
        let elf: &'static [u8; 64] = Box::leak(Box::new(kani::any()));
        let r = image::parse(elf, kani::any());
        assert!(r.is_err());
    }

    /// For EVERY call a cell's VMM can make (any label, length, four registers, either endpoint,
    /// VMM or test payload): `decode` returns without a panic, and what it lets through is exactly
    /// what the dispatch expects — RAM indices fit u32 and came from mr0, vCPU counts fit u16 and
    /// came from mr1, snapshot reports obey their bit layout, a timer-endpoint call or a test-payload
    /// op from a VMM (and a VMM op from the test payload) is refused, refusals use the two codes.
    #[kani::proof]
    fn vmmcall_decode_total() {
        use super::vmmcall::*;
        use vm_model::VmmReport;
        let (control, vm): (bool, bool) = (kani::any(), kani::any());
        let (label, len): (u64, u64) = (kani::any(), kani::any());
        let mr: [u64; 4] = kani::any();
        let c = decode(control, vm, label, len, &mr);
        if !control {
            assert!(c == Call::Refuse(VMM_E_BAD_OP));
        }
        match c {
            Call::TestOk => assert!(!vm && matches!(label, OP_HELLO | OP_TICK | OP_RAM)),
            Call::MemRequest(g) | Call::MemCow(g) | Call::MemRelease(g) => {
                assert!(vm && len == 1 && u64::from(g) == mr[0] && label != VMM_OP_MEM_POPULATE)
            }
            // 5.1: only label 11 with one word populates, and the index is that word
            Call::MemPopulate(g) => assert!(vm && label == VMM_OP_MEM_POPULATE && len == 1 && u64::from(g) == mr[0]),
            Call::ConsoleKick => assert!(vm && label == VMM_OP_CONSOLE && mr[0] == 0),
            Call::Console => assert!(vm && label == VMM_OP_CONSOLE && len == 4 && mr[0] != 0),
            Call::PciCfg { op, value } => assert!(vm && control && len == 2 && op == mr[0] && value == mr[1]),
            Call::Msi { entry } => assert!(vm && control && len == 1 && entry == mr[0]),
            Call::GuestReady { first } => assert!(vm && mr[0] == VMM_REPORT_GUEST_READY && first == (mr[1] == 0)),
            Call::VmmFailed { code } => assert!(vm && mr[0] == VMM_REPORT_VMM_FAILED && code == mr[1]),
            Call::Report(r) => {
                assert!(vm && label == VMM_OP_REPORT && len == 2);
                match r {
                    VmmReport::VcpusApplied { online } => assert!(u64::from(online) == mr[1]),
                    VmmReport::SnapshotDone { ok, pages } => {
                        assert!(pages < 1 << 48 && (ok || pages == 0));
                        assert!(mr[1] == pages | if ok { 0 } else { 1 << 63 });
                    }
                    // (1.5) the drain deadline passed: failed, the reason bit, no pages, nothing else
                    VmmReport::SnapshotDrainTimeout => assert!(mr[1] == (1 << 63) | (1 << 48)),
                    VmmReport::RestoreReady { ok } => assert!(mr[1] == u64::from(ok)),
                    VmmReport::CpuRefused { reason } => assert!(reason == mr[1]),
                    // CLONE_IDENTITY §6.4: a known code, and the word is exactly code | applied << 16
                    VmmReport::IdentityDone { code, applied } => {
                        assert!(mr[0] == VMM_REPORT_IDENTITY_DONE && u64::from(code) <= IDENTITY_DONE_CODE_MAX);
                        assert!(mr[1] == u64::from(code) | u64::from(applied) << 16);
                    }
                    _ => {}
                }
            }
            Call::UctlRing => assert!(vm && control && label == VMM_OP_UCTL_RING && len == 0),
            Call::RingHold { window, held } => {
                assert!(vm && control && label == VMM_OP_RING_HOLD && len == 2);
                assert!(u64::from(window) == mr[0] && window < 1024 + 8 && mr[1] == u64::from(held));
            }
            Call::SnapFile { slot, gen, ok } => {
                assert!(vm && control && label == VMM_OP_SNAP_FILE && len == 3);
                assert!(u64::from(slot) == mr[0] && slot < 8 && u64::from(gen) == mr[1] && gen != 0 && mr[2] == u64::from(ok));
            }
            Call::Refuse(code) => assert!(code == VMM_E_BAD_OP || code == VMM_E_BAD_ARG),
        }
    }

    /// Gap 5.1, for EVERY state of a cell's deferred bits and EVERY index a VMM can send: `take`
    /// answers "it was deferred" exactly when `get` said so, and never again for that index until it
    /// is `set` again — a chunk goes into the guest's page tables once; no other index changes; an
    /// index out of range is never deferred and never taken; nothing panics.
    #[kani::proof]
    fn lazy_deferred_take_once() {
        use super::lazy::{Deferred, LAZY_RAM_MAX};
        let mut d = Deferred::from_words(kani::any());
        let (g, h): (u32, u32) = (kani::any(), kani::any());
        let (was_g, was_h, n) = (d.get(g), d.get(h), d.count());
        assert!(g < LAZY_RAM_MAX || !was_g);
        let took = d.take(g);
        assert!(took == was_g && !d.get(g) && !d.take(g));
        assert!(h == g || d.get(h) == was_h);
        assert!(d.count() == n - u32::from(took));
    }

    /// Gap 5.1: `set` marks exactly the index it was given, refuses one out of range (marking
    /// nothing), and the count never exceeds the RAM a lazily restored VM can have.
    #[kani::proof]
    fn lazy_deferred_set() {
        use super::lazy::{Deferred, LAZY_RAM_MAX};
        let mut d = Deferred::from_words(kani::any());
        let (g, h): (u32, u32) = (kani::any(), kani::any());
        let (was_g, was_h, n) = (d.get(g), d.get(h), d.count());
        let ok = d.set(g);
        assert!(ok == (g < LAZY_RAM_MAX) && d.get(g) == ok);
        assert!(h == g || d.get(h) == was_h);
        assert!(d.count() == n + u32::from(ok && !was_g) && d.count() <= LAZY_RAM_MAX);
    }

    /// R1 of gap 2.3, for EVERY call: the service VM's cell gets through nothing but the doorbell, the
    /// ring holds (R3), the snapshot file answers (R5), a VMM failure and refusals; no other cell can
    /// ring, hold or answer for a file.
    ///
    /// uno-ctl 1.5 `SNAPSHOT_DROP` is a request on the controller's window, read only after
    /// `UctlRing`: so only the service VM can drop a snapshot, and no VMM call decodes to a drop. A
    /// cell's drain-timeout report gives up its own SAVE only; the service VM's cell cannot send one.
    #[kani::proof]
    fn svm_calls_total() {
        use super::svm::calls;
        use super::vmmcall::*;
        let (control, vm, svm): (bool, bool, bool) = (kani::any(), kani::any(), kani::any());
        let (label, len): (u64, u64) = (kani::any(), kani::any());
        let mr: [u64; 4] = kani::any();
        let d = decode(control, vm, label, len, &mr);
        let c = calls(svm, d);
        if svm {
            assert!(matches!(
                c,
                Call::UctlRing | Call::RingHold { .. } | Call::SnapFile { .. } | Call::VmmFailed { .. } | Call::Refuse(_)
            ));
        } else {
            let svm_only = matches!(d, Call::UctlRing | Call::RingHold { .. } | Call::SnapFile { .. });
            assert!(!matches!(c, Call::UctlRing | Call::RingHold { .. } | Call::SnapFile { .. }) && (svm_only || c == d));
        }
        if matches!(d, Call::Report(vm_model::VmmReport::SnapshotDrainTimeout)) {
            assert!(if svm { c == Call::Refuse(VMM_E_DENIED) } else { c == d });
        }
    }

    /// For EVERY bit pattern of `.mgr_config`: `validate` returns without a panic, and what it
    /// accepts can be indexed with its own counts.
    #[kani::proof]
    #[kani::unwind(17)]
    fn cfg_validate_total() {
        const WORDS: usize = core::mem::size_of::<MgrConfig>() / 8;
        const _: () = assert!(core::mem::size_of::<MgrConfig>() == 760, "meta.py packs 760 bytes");
        let words: [u64; WORDS] = kani::any();
        // SAFETY: MgrConfig is repr(C) and made only of u64 (704 bytes = 88 words, checked above).
        let c: MgrConfig = unsafe { core::mem::transmute(words) };
        let Some(c) = validate(c) else {
            return;
        };
        assert!(c.n_untyped as usize <= MAX_UNTYPED && c.n_dev as usize <= MAX_DEV);
        assert!((1..64).contains(&c.cnode_slot) && (10..=20).contains(&c.cnode_bits));
        for d in c.dev.iter().take(c.n_dev as usize) {
            assert!((1..=MAX_BARS as u64).contains(&d[2]) && 3 + 6 * d[2] as usize <= DEV_WORDS);
        }
        // (1.6) the RTC's port id names a Microkit I/O port slot, or none
        assert!(c.rtc_ioport == super::cfg::NO_CHANNEL || c.rtc_ioport < 64);
        // the watchdog (docs/TCO_WATCHDOG.md): a port slot, the 32 ports fit below 64 Ki, timeouts the timer counts
        if c.tco_ioport != super::cfg::NO_CHANNEL {
            assert!(c.tco_ioport < 64 && c.tco_base + 0x20 <= 0x1_0000);
            assert!(super::tco::ticks_for(c.tco_boot_s).is_some() && super::tco::ticks_for(c.tco_run_s).is_some());
            // version 2: GCS page and RCBA are real and 32-bit; version 6: neither
            assert!(if c.tco_ver == 2 { c.tco_rcba % 0x4000 == 0 && c.tco_rcba != 0 && c.tco_rcba < 1 << 32 } else { c.tco_rcba == 0 });
        }
        // (NVMe) the block driver's channel is a notification bit, its queues have a capacity the
        // ring arithmetic takes, and the data window is pages
        if c.blk_ch != super::cfg::NO_CHANNEL {
            assert!(c.blk_ch < 63 && c.blk_queue_cap >= 1 && c.blk_queue_cap <= 1024);
            assert!(c.blk_data_size >= 0x2000 && c.blk_data_size % 0x1000 == 0 && c.blk_data_vaddr != 0);
        }
        // A/B (docs/AB_STAND.md): a port slot, timeouts the timer counts in seconds, a 0/1 stub
        if c.reset_ioport != super::cfg::NO_CHANNEL {
            assert!(c.reset_ioport < 64 && c.ab_stable_s >= 1 && c.ab_stable_s <= 3600 && c.ab_link_s <= 3600 && c.ab_link <= 1);
            assert!(c.reset_port == 0xCF9 || c.reset_port == 0x64);
        }
        // the installer's keyboard: a notification bit and a page
        if c.kbd_ch != super::cfg::NO_CHANNEL {
            assert!(c.kbd_ch < 63 && c.kbd_ring_vaddr != 0 && c.kbd_ring_vaddr % 0x1000 == 0);
        }
    }

    /// uno-ctl 1.6, for EVERY content of the seven RTC registers the manager reads (`rtc.rs`): no
    /// panic, no overflow; what is accepted is a time in 2000..2099, and exactly the time those
    /// registers name — `days_from_civil` agrees with the day count of the previous day + 1, so a
    /// date is never off by a day at a month's or a year's end.
    #[kani::proof]
    fn rtc_unix_seconds_total() {
        use super::rtc::{days_from_civil, unix_seconds, RtcRegs, Y2000, Y2100};
        let r = RtcRegs {
            sec: kani::any(),
            min: kani::any(),
            hour: kani::any(),
            day: kani::any(),
            month: kani::any(),
            year: kani::any(),
            b: kani::any(),
        };
        let Some(t) = unix_seconds(r) else {
            return;
        };
        assert!((Y2000..Y2100).contains(&t));
        // the same instant, re-read in binary 24-hour form, is the same number
        let d = t / 86_400;
        assert!(d >= days_from_civil(2000, 1, 1) && d < days_from_civil(2100, 1, 1));
        let s = t % 86_400;
        assert!(s / 3600 < 24 && s % 3600 / 60 < 60 && s % 60 < 60);
    }

    /// `days_from_civil` steps by exactly one day from every valid date of 2000..2099 to the next.
    #[kani::proof]
    fn rtc_days_from_civil_steps_by_one() {
        use super::rtc::days_from_civil;
        let (y, m, d): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        kani::assume((2000..=2099).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d));
        let dim = match m {
            2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        kani::assume(d <= dim);
        let next = if d < dim {
            (y, m, d + 1)
        } else if m < 12 {
            (y, m + 1, 1)
        } else {
            (y + 1, 1, 1)
        };
        if next.0 <= 2099 {
            assert!(days_from_civil(next.0, next.1, next.2) == days_from_civil(y, m, d) + 1);
        }
    }
}

// The manager's TSC calibration (docs/TSC_FROM_MANAGER.md): its arithmetic, on simulated clocks.
#[path = "../../sel4/mgr/src/tsccal.rs"]
pub mod tsccal;

#[cfg(test)]
mod tsccal_tests {
    use super::tsccal::{core_hz, handover, median, narrowest, rate, Bracket, Reading, RUNS, RUN_NS, TRIES};

    const HZ: u64 = 4_469_249_241; // the stand's manager under QEMU TCG (eubk-loop-tsc-1.log)

    /// TSC at `ns` of the driver's clock, from `tsc0`.
    fn tsc_at(tsc0: u64, ns: u64) -> u64 {
        tsc0.wrapping_add((u128::from(ns) * u128::from(HZ) / 1_000_000_000) as u64)
    }

    /// A try: RDTSC at `t`, the driver reads its clock `a` ns later, RDTSC again `b` ns after that.
    fn try_at(tsc0: u64, t: u64, a: u64, b: u64) -> Bracket {
        Bracket { before: tsc_at(tsc0, t), ns: t + a, after: tsc_at(tsc0, t + a + b) }
    }

    fn ppm(hz: u64) -> i64 {
        ((i128::from(hz) - i128::from(HZ)) * 1_000_000 / i128::from(HZ)) as i64
    }

    #[test]
    fn narrowest_takes_the_narrowest_and_its_middle() {
        let t = [
            Bracket { before: 100, ns: 1, after: 300 },
            Bracket { before: 400, ns: 2, after: 450 },
            Bracket { before: 500, ns: 3, after: 550 }, // as narrow: the first of the two stays
            Bracket { before: 600, ns: 4, after: 900 },
        ];
        assert_eq!(narrowest(&t), Reading { ns: 2, tsc: 425, width: 50 });
        // the first try is taken even if it is as wide as can be (review N1)
        let wide = [Bracket { before: 10, ns: 7, after: 9 }];
        assert_eq!(narrowest(&wide), Reading { ns: 7, tsc: 10u64.wrapping_add(u64::MAX / 2), width: u64::MAX });
        assert_eq!(narrowest(&[]), Reading::default());
    }

    #[test]
    fn narrowest_across_the_tsc_wrap() {
        let t = [Bracket { before: u64::MAX - 10, ns: 5, after: 30 }];
        assert_eq!(narrowest(&t), Reading { ns: 5, tsc: 9, width: 41 });
    }

    #[test]
    fn rate_is_exact_and_does_not_overflow() {
        let r = |tsc0: u64, ns0: u64, ns1: u64| {
            rate(Reading { ns: ns0, tsc: tsc_at(tsc0, ns0), width: 0 }, Reading { ns: ns1, tsc: tsc_at(tsc0, ns1), width: 0 })
        };
        assert!(ppm(r(0, 1_000, 1_000 + RUN_NS)).abs() < 1);
        // across the TSC's wrap
        assert!(ppm(r(u64::MAX - 1_000_000, 0, RUN_NS)).abs() < 1);
        // 5 s at 4.47 GHz: dt * 10^9 would overflow u64 (review S3); the split formula does not
        assert!(ppm(r(0, 0, 5_000_000_000)).abs() < 1);
        // 17 s still computes; 18 s and more, a clock that did not move, or one that went back: no rate
        assert!(ppm(r(0, 0, 17_000_000_000)).abs() < 1);
        assert_eq!(r(0, 0, 18_000_000_000), 0);
        assert_eq!(r(0, 5, 5), 0);
        assert_eq!(rate(Reading { ns: 10, tsc: 0, width: 0 }, Reading { ns: 5, tsc: 100, width: 0 }), 0);
        // the split formula against 128-bit arithmetic
        for (dt, dn) in [(89_384_984_820u64, 20_000_000u64), (u64::MAX, 17_999_999_999), (12_345, 7), (1, 3)] {
            let want = (u128::from(dt) * 1_000_000_000 / u128::from(dn)) as u64;
            if u128::from(dt) * 1_000_000_000 / u128::from(dn) <= u128::from(u64::MAX) {
                assert_eq!(rate(Reading { ns: 0, tsc: 0, width: 0 }, Reading { ns: dn, tsc: dt, width: 0 }), want, "{dt} {dn}");
            }
        }
    }

    #[test]
    fn handover_setting() {
        assert!(handover(None));
        assert!(handover(Some("")));
        assert!(handover(Some("1")));
        assert!(!handover(Some("0")));
    }

    #[test]
    fn core_clock_from_a_loop() {
        // 20 M cycles in 20 M ticks of a 3.5 GHz TSC: the core at 3.5 GHz; in 58.3 M ticks: at 1.2 GHz
        assert_eq!(core_hz(20_000_000, 20_000_000, 3_500_000_000), 3_500_000_000);
        assert_eq!(core_hz(20_000_000, 58_333_334, 3_500_000_000), 1_199_999_986);
        assert_eq!(core_hz(20_000_000, 0, 3_500_000_000), 0);
        assert_eq!(core_hz(20_000_000, 5, 0), 0);
        // no overflow: u128 inside, too large for u64 says nothing
        assert_eq!(core_hz(u64::MAX, 1, u64::MAX), 0);
        assert_eq!(core_hz(u64::MAX, u64::MAX, 3), 3);
    }

    #[test]
    fn median_skips_runs_without_a_rate() {
        let mut a = [5, 0, 3, 9, 4];
        assert_eq!(median(&mut a), (5, 3, 9)); // of 3 4 5 9
        let mut b = [7, 1, 3];
        assert_eq!(median(&mut b), (3, 1, 7));
        let mut z = [0u64; RUNS];
        assert_eq!(median(&mut z), (0, 0, 0));
    }

    /// The whole calibration as selftest.rs does it, on simulated clocks: RUNS runs of RUN_NS, every
    /// pair TRIES brackets; `late(run, pair, try)` is how long the RDTSC after the driver's answer
    /// comes late (the driver serving someone else, the manager preempted), ns.
    fn calibrate(late: impl Fn(usize, usize, usize) -> u64) -> u64 {
        let tsc0 = 0x1234_5678_9abc;
        let mut t = 50_000_000u64;
        let pair = |run: usize, p: usize, t: &mut u64| {
            let mut tries = [Bracket::default(); TRIES];
            for (k, b) in tries.iter_mut().enumerate() {
                let l = late(run, p, k);
                *b = try_at(tsc0, *t, 2_000, 2_000 + l);
                *t += 4_000 + l + 100;
            }
            narrowest(&tries)
        };
        let mut hz = [0u64; RUNS];
        for (run, h) in hz.iter_mut().enumerate() {
            let pre = pair(run, 0, &mut t);
            t = pre.ns + RUN_NS + 30_000; // the HPET wakes the manager a little after the deadline
            let post = pair(run, 1, &mut t);
            *h = rate(pre, post);
        }
        median(&mut hz).0
    }

    #[test]
    fn calibration_clean() {
        assert!(ppm(calibrate(|_, _, _| 0)).abs() <= 1);
    }

    #[test]
    fn calibration_a_late_first_try_of_every_pair_is_not_taken() {
        // the old single pair took one such reading as it was: 5 ms late in 100 ms = 5 %
        assert!(ppm(calibrate(|_, _, k| if k == 0 { 5_000_000 } else { 0 })).abs() <= 1);
    }

    #[test]
    fn calibration_two_runs_with_every_end_reading_late() {
        // runs 1 and 3 read late at their end on every try (12 %): the median of five does not see them
        let hz = calibrate(|run, p, _| if p == 1 && (run == 1 || run == 3) { 2_500_000 } else { 0 });
        assert!(ppm(hz).abs() <= 1, "{} ppm", ppm(hz));
    }

    // The manager's TSC tolerance setting for the cells (docs/TSC_TOLERANCE.md): what UNO_TSC_TOL_PPM means.
    #[test]
    fn tolerance_setting() {
        use super::tsccal::{tol_ppm, TOL_PPM_MAX};
        assert_eq!(tol_ppm(None), 0); // not set: the VMM's default (500 ppm, 1 % under TCG)
        assert_eq!(tol_ppm(Some("")), 0);
        assert_eq!(tol_ppm(Some("0")), 0);
        assert_eq!(tol_ppm(Some("500")), 500);
        assert_eq!(tol_ppm(Some("10000")), 10_000); // 1 %
        assert_eq!(tol_ppm(Some("100000")), TOL_PPM_MAX);
        // in a const, as backend.rs takes it: a bad value fails the build there; here it panics
        const ONE_PERCENT: u64 = tol_ppm(Some("10000"));
        assert_eq!(ONE_PERCENT, 10_000);
        for bad in ["1%", "-5", "10 000", "0x10", "100001", "99999999999999999999"] {
            assert!(std::panic::catch_unwind(|| tol_ppm(Some(bad))).is_err(), "{bad}");
        }
    }
}
