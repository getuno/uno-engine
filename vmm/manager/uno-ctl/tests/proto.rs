// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Unit tests of the protocol: every command, the exact byte layout, garbage and truncation.

use uno_ctl::testkit::check_request;
use uno_ctl::*;

const GIB: u64 = 1 << 30;

fn hdr(seq: u32, vm_id: u64) -> Header {
    Header { ver_minor: VERSION_MINOR, seq, vm_id, incarnation: 0 }
}

fn sample_create() -> Create {
    Create {
        tenant: 0x1111_2222_3333_4444,
        mem_max_bytes: 4 * GIB,
        mem_possible_bytes: 16 * GIB,
        budget: Budget { quota_us: 200_000, period_us: 100_000 },
        vcpu_online: 2,
        vcpu_possible: 8,
        boot_mode: BootMode::Boot,
        disk_ring: 7,
        net_ring: 8,
        disk2_ring: RING_NONE,
        boot_arg: 0xB007_B007_B007_B007,
        guest_mac: [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
        guest_ip4: [10, 30, 1, 77],
        pci_dev: PCI_DEV_PRESENT | 0x0038,
        console_ring: CONSOLE_RING_PRESENT | 9,
        cpu_profile: 0xC0FF_EE00_1234_5678,
        wall_clock_ns: 0x1878_6A0C_5E2B_9F00,
    }
}

/// One valid request per command.
fn samples() -> Vec<Request> {
    let vm = 0x0102_0304_0506_0708;
    vec![
        Request { hdr: hdr(1, 0), cmd: Command::Hello },
        Request { hdr: hdr(2, vm), cmd: Command::Create(sample_create()) },
        Request { hdr: Header { incarnation: 5, ..hdr(3, vm) }, cmd: Command::Destroy },
        Request { hdr: hdr(4, vm), cmd: Command::Pause },
        Request { hdr: hdr(5, vm), cmd: Command::Resume },
        Request {
            hdr: hdr(6, vm),
            cmd: Command::Snapshot(Snapshot {
                resume_after: true,
                incremental: true,
                snapshot_handle: 0xAAAA,
                parent_handle: 0xBBBB,
            }),
        },
        Request {
            hdr: hdr(7, vm),
            cmd: Command::Restore(Restore {
                lazy: true,
                snapshot_handle: 0xCCCC,
                guest_mac: [0x02, 0, 10, 30, 0, 99],
                identity_mask: IDENTITY_MASK_KNOWN,
            }),
        },
        Request { hdr: hdr(8, vm), cmd: Command::SetBudget(Budget { quota_us: 50_000, period_us: 100_000 }) },
        Request { hdr: hdr(9, vm), cmd: Command::BalloonTarget { target_bytes: 2 * GIB } },
        Request { hdr: hdr(10, vm), cmd: Command::Stats },
        Request { hdr: hdr(11, 0), cmd: Command::Stats },
        Request { hdr: hdr(12, 0), cmd: Command::List { cursor: 18 } },
        Request { hdr: hdr(13, 0), cmd: Command::Event },
        Request {
            hdr: hdr(14, vm),
            cmd: Command::Fork(Fork {
                child_paused: true,
                child_id: vm + 1,
                disk_ring: 1,
                net_ring: 2,
                disk2_ring: 3,
                guest_mac: [2, 0, 0, 0, 0, 9],
                guest_ip4: [10, 30, 0, 9],
            }),
        },
        Request { hdr: hdr(15, vm), cmd: Command::DirtyLog(DirtyLog { op: DirtyOp::FetchAndClear, handle: 0xD1 }) },
        Request { hdr: hdr(16, vm), cmd: Command::SetVcpus { vcpu_online: 6 } },
        Request { hdr: hdr(17, vm), cmd: Command::SetMemMax { mem_max_bytes: 8 * GIB } },
        Request { hdr: hdr(18, vm), cmd: Command::Power { action: PowerAction::CtrlAltDel, grace_ms: 30_000 } },
        Request {
            hdr: hdr(19, vm),
            cmd: Command::SetGuestAddr { guest_mac: [0x02, 0, 10, 30, 1, 77], guest_ip4: [10, 30, 1, 77] },
        },
        // 1.4: the plain RESTORE of a 1.3 client next to the one with a fresh identity above
        Request { hdr: hdr(20, vm), cmd: Command::Restore(Restore::plain(false, 0xCCCD)) },
        // 1.5
        Request { hdr: hdr(21, 0), cmd: Command::SnapshotDrop { snapshot_handle: 0xD20F } },
    ]
}

// Independent readers for the layout tests: plain offsets, as a C or Go client would use.
fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

#[test]
fn sizes_are_what_the_spec_says() {
    assert_eq!(REQ_SIZE, 256);
    assert_eq!(REQ_CMD_SIZE, 128);
    assert_eq!(RSP_SIZE, 256);
    assert_eq!(REQ_MAGIC.to_le_bytes(), *b"UCTL");
    assert_eq!(RSP_MAGIC.to_le_bytes(), *b"UCTR");
    assert_eq!(shared::REQ_OFFSET, 0);
    assert_eq!(shared::RSP_OFFSET, 4096);
    assert_eq!(40 + LIST_MAX * 24, RSP_SIZE);
    assert!(40 + EVENT_MAX * 32 <= RSP_SIZE);
}

#[test]
fn opcode_numbers_are_frozen() {
    let expect: [(Opcode, u16); 19] = [
        (Opcode::Hello, 0x01),
        (Opcode::Create, 0x10),
        (Opcode::Destroy, 0x11),
        (Opcode::Pause, 0x12),
        (Opcode::Resume, 0x13),
        (Opcode::Power, 0x14),
        (Opcode::Snapshot, 0x20),
        (Opcode::Restore, 0x21),
        (Opcode::Fork, 0x22),
        (Opcode::DirtyLog, 0x23),
        (Opcode::SnapshotDrop, 0x24),
        (Opcode::SetBudget, 0x30),
        (Opcode::BalloonTarget, 0x31),
        (Opcode::SetVcpus, 0x32),
        (Opcode::SetMemMax, 0x33),
        (Opcode::SetGuestAddr, 0x34),
        (Opcode::Stats, 0x40),
        (Opcode::List, 0x41),
        (Opcode::Event, 0x42),
    ];
    assert_eq!(Opcode::ALL.len(), expect.len());
    for (op, n) in expect {
        assert_eq!(op.wire(), n);
        assert_eq!(Opcode::from_wire(n), Some(op));
    }
    // every other number is unknown
    let known: Vec<u16> = expect.iter().map(|e| e.1).collect();
    for n in 0..=u16::MAX {
        assert_eq!(Opcode::from_wire(n).is_some(), known.contains(&n));
    }
}

#[test]
fn create_layout_matches_the_spec_byte_for_byte() {
    let c = sample_create();
    let req = Request {
        hdr: Header { ver_minor: 3, seq: 0xA1B2_C3D4, vm_id: 0x0102_0304_0506_0708, incarnation: 0 },
        cmd: Command::Create(c),
    };
    let b = req.encode();
    // header
    assert_eq!(&b[0..4], b"UCTL");
    assert_eq!(u16_at(&b, 4), 1);
    assert_eq!(u16_at(&b, 6), 3);
    assert_eq!(u32_at(&b, 8), 0xA1B2_C3D4);
    assert_eq!(u16_at(&b, 12), 0x10);
    assert_eq!(u16_at(&b, 14), 0);
    assert_eq!(u64_at(&b, 16), 0x0102_0304_0506_0708);
    assert_eq!(u64_at(&b, 24), 0);
    // payload
    assert_eq!(u64_at(&b, 32), c.tenant);
    assert_eq!(u64_at(&b, 40), c.mem_max_bytes);
    assert_eq!(u64_at(&b, 48), c.mem_possible_bytes);
    assert_eq!(u32_at(&b, 56), c.budget.quota_us);
    assert_eq!(u32_at(&b, 60), c.budget.period_us);
    assert_eq!(u16_at(&b, 64), c.vcpu_online);
    assert_eq!(u16_at(&b, 66), c.vcpu_possible);
    assert_eq!(b[68], 1);
    assert_eq!(&b[69..72], &[0, 0, 0]);
    assert_eq!(u32_at(&b, 72), 7);
    assert_eq!(u32_at(&b, 76), 8);
    assert_eq!(u32_at(&b, 80), 0xFFFF_FFFF);
    assert_eq!(u32_at(&b, 84), 0x8000_0038, "pci_dev (1.2)");
    assert_eq!(u64_at(&b, 88), c.boot_arg);
    assert_eq!(&b[96..102], &c.guest_mac);
    assert_eq!(&b[102..104], &[0, 0]);
    assert_eq!(&b[104..108], &c.guest_ip4);
    assert_eq!(u32_at(&b, 108), 0x8000_0009, "console_ring (1.3)");
    assert_eq!(u64_at(&b, 112), 0xC0FF_EE00_1234_5678, "cpu_profile (1.3)");
    assert_eq!(u64_at(&b, 120), 0x1878_6A0C_5E2B_9F00, "wall_clock_ns (1.6)");
    assert!(b[128..].iter().all(|&x| x == 0), "authentication area");
    assert_eq!(b.len(), 256);
    assert_eq!(parse(&b), Ok(req));
}

#[test]
fn other_request_layouts_match_the_spec() {
    let all = samples();
    let find = |op: Opcode| all.iter().find(|r| r.cmd.opcode() == op).unwrap().encode();

    let b = find(Opcode::Destroy);
    assert_eq!(u16_at(&b, 12), 0x11);
    assert_eq!(u64_at(&b, 24), 5, "incarnation");
    assert!(b[32..].iter().all(|&x| x == 0));

    let b = find(Opcode::Snapshot);
    assert_eq!(u16_at(&b, 14), 0b11, "RESUME_AFTER | INCREMENTAL");
    assert_eq!(u64_at(&b, 32), 0xAAAA);
    assert_eq!(u64_at(&b, 40), 0xBBBB);
    assert!(b[48..].iter().all(|&x| x == 0));

    let b = find(Opcode::Restore);
    assert_eq!(u16_at(&b, 14), 0b11, "LAZY | FRESH_IDENTITY");
    assert_eq!(u64_at(&b, 32), 0xCCCC);
    assert_eq!(&b[40..46], &[0x02, 0, 10, 30, 0, 99], "guest_mac (1.4)");
    assert_eq!(&b[46..48], &[0, 0]);
    assert_eq!(u32_at(&b, 48), 0xF, "identity_mask (1.4)");
    assert!(b[52..].iter().all(|&x| x == 0));
    let b = all.iter().find(|r| r.hdr.seq == 20).unwrap().encode();
    assert_eq!(u16_at(&b, 14), 0, "a plain restore: no flags");
    assert_eq!(u64_at(&b, 32), 0xCCCD);
    assert!(b[40..].iter().all(|&x| x == 0), "a plain restore: zeros from 40 as in 1.3");

    let b = find(Opcode::SetBudget);
    assert_eq!(u32_at(&b, 32), 50_000);
    assert_eq!(u32_at(&b, 36), 100_000);

    let b = find(Opcode::BalloonTarget);
    assert_eq!(u64_at(&b, 32), 2 * GIB);

    let b = find(Opcode::List);
    assert_eq!(u32_at(&b, 32), 18);

    let b = find(Opcode::Fork);
    assert_eq!(u16_at(&b, 12), 0x22);
    assert_eq!(u16_at(&b, 14), 1, "CHILD_PAUSED");
    assert_eq!(u64_at(&b, 32), 0x0102_0304_0506_0709);
    assert_eq!(u32_at(&b, 40), 1);
    assert_eq!(u32_at(&b, 44), 2);
    assert_eq!(u32_at(&b, 48), 3);
    assert_eq!(u32_at(&b, 52), 0);
    assert_eq!(&b[56..62], &[2, 0, 0, 0, 0, 9]);
    assert_eq!(&b[64..68], &[10, 30, 0, 9]);

    let b = find(Opcode::DirtyLog);
    assert_eq!(b[32], 3);
    assert_eq!(u64_at(&b, 40), 0xD1);

    let b = find(Opcode::SetVcpus);
    assert_eq!(u16_at(&b, 32), 6);

    let b = find(Opcode::SetMemMax);
    assert_eq!(u64_at(&b, 32), 8 * GIB);

    // 1.3
    let b = find(Opcode::Power);
    assert_eq!((u16_at(&b, 12), u16_at(&b, 14)), (0x14, 0));
    assert_eq!(b[32], 2, "action: Ctrl+Alt+Del");
    assert_eq!(&b[33..36], &[0, 0, 0]);
    assert_eq!(u32_at(&b, 36), 30_000, "grace_ms");
    assert!(b[40..].iter().all(|&x| x == 0));

    let b = find(Opcode::SetGuestAddr);
    assert_eq!(u16_at(&b, 12), 0x34);
    assert_eq!(&b[32..38], &[0x02, 0, 10, 30, 1, 77]);
    assert_eq!(&b[38..40], &[0, 0]);
    assert_eq!(&b[40..44], &[10, 30, 1, 77]);
    assert!(b[44..].iter().all(|&x| x == 0));

    // 1.5
    let b = find(Opcode::SnapshotDrop);
    assert_eq!((u16_at(&b, 12), u16_at(&b, 14)), (0x24, 0));
    assert_eq!((u64_at(&b, 16), u64_at(&b, 24)), (0, 0), "node-wide: no VM, no incarnation");
    assert_eq!(u64_at(&b, 32), 0xD20F);
    assert!(b[40..].iter().all(|&x| x == 0));
}

#[test]
fn every_command_round_trips() {
    let all = samples();
    // the samples cover every opcode
    for op in Opcode::ALL {
        assert!(all.iter().any(|r| r.cmd.opcode() == *op), "no sample for {op:?}");
    }
    for req in &all {
        let raw = req.encode();
        let back = parse(&raw).unwrap_or_else(|e| panic!("{req:?} rejected: {e:?}"));
        assert_eq!(&back, req);
        assert_eq!(back.encode(), raw);
        assert_eq!(peek_seq(&raw), req.hdr.seq);
        assert_eq!(peek_opcode(&raw), req.cmd.opcode().wire());
        check_request(&back).unwrap();
    }
}

/// Nothing in a request is ignored: flipping any single bit of a valid request either makes it
/// invalid or changes what it means (and then it still re-encodes to exactly the bytes received).
#[test]
fn no_bit_of_a_request_is_ignored() {
    for req in samples() {
        let raw = req.encode();
        for bit in 0..REQ_SIZE * 8 {
            let mut m = raw;
            m[bit / 8] ^= 1 << (bit % 8);
            match parse(&m) {
                Err(rej) => assert_ne!(rej.status, Status::Ok),
                Ok(other) => {
                    assert_ne!(other, req, "bit {bit} of {:?} is ignored", req.cmd.opcode());
                    assert_eq!(other.encode(), m, "bit {bit}: accepted but not canonical");
                    check_request(&other).unwrap();
                }
            }
        }
    }
}

#[test]
fn reserved_tail_must_be_zero_for_every_command() {
    for req in samples() {
        let raw = req.encode();
        // the last byte of the request is reserved in every command
        let mut m = raw;
        m[REQ_SIZE - 1] = 1;
        let rej = parse(&m).unwrap_err();
        assert_eq!(rej.status, Status::ReservedNonZero, "{:?}", req.cmd.opcode());
        assert_eq!(rej.seq, req.hdr.seq);
        assert_eq!(rej.opcode, req.cmd.opcode().wire());
    }
}

#[test]
fn truncated_and_oversized_requests_are_refused() {
    for req in samples() {
        let raw = req.encode();
        let mut long = [0u8; 600];
        long[..REQ_SIZE].copy_from_slice(&raw);
        for len in 0..=600usize {
            if len == REQ_SIZE {
                continue;
            }
            let rej = parse(&long[..len]).unwrap_err();
            assert_eq!(rej.status, Status::BadLength, "len {len}");
            assert_eq!(rej.detail, len as u32);
            if len >= 32 {
                assert_eq!(rej.seq, req.hdr.seq, "seq is echoed once the header is there");
            } else {
                assert_eq!((rej.seq, rej.opcode), (0, 0));
            }
        }
    }
}

#[test]
fn garbage_headers_are_refused() {
    let good = samples()[1].encode();

    // an all-zero page (the state before the first request) is not a request
    let rej = parse(&[0u8; REQ_SIZE]).unwrap_err();
    assert_eq!(rej.status, Status::BadMagic);

    let mut m = good;
    m[0] = b'X';
    assert_eq!(parse(&m).unwrap_err().status, Status::BadMagic);

    // the response magic is not accepted as a request
    let mut m = good;
    m[0..4].copy_from_slice(b"UCTR");
    assert_eq!(parse(&m).unwrap_err().status, Status::BadMagic);

    for major in [0u16, 2, 0xFFFF] {
        let mut m = good;
        m[4..6].copy_from_slice(&major.to_le_bytes());
        let rej = parse(&m).unwrap_err();
        assert_eq!(rej.status, Status::Version);
        assert_eq!(rej.detail, (u32::from(VERSION_MAJOR) << 16) | u32::from(VERSION_MINOR));
        assert_eq!(rej.seq, 2);
    }

    // a newer minor of the same major is accepted as long as it uses nothing new
    let mut m = good;
    m[6..8].copy_from_slice(&7u16.to_le_bytes());
    assert_eq!(parse(&m).unwrap().hdr.ver_minor, 7);

    for op in [0u16, 0x02, 0x15, 0x25, 0x35, 0x43, 0xFFFF] {
        let mut m = good;
        m[12..14].copy_from_slice(&op.to_le_bytes());
        let rej = parse(&m).unwrap_err();
        assert_eq!(rej.status, Status::UnknownCmd, "opcode {op:#x}");
        assert_eq!(rej.opcode, op);
    }
}

fn rejects(req: Request, status: Status, field: Field) {
    let rej = parse(&req.encode()).expect_err("must be refused");
    assert_eq!((rej.status, rej.detail), (status, field.wire()), "{:?}", req.cmd);
}

#[test]
fn create_validates_every_field() {
    let vm = 9;
    let with = |f: &dyn Fn(&mut Create)| {
        let mut c = sample_create();
        f(&mut c);
        Request { hdr: hdr(1, vm), cmd: Command::Create(c) }
    };
    use uno_ctl::Field as F;
    use uno_ctl::Status::InvalidArg as Inv;

    rejects(with(&|c| c.tenant = 0), Inv, F::Tenant);
    rejects(with(&|c| c.mem_max_bytes = 0), Inv, F::MemMax);
    rejects(with(&|c| c.mem_max_bytes = CHUNK_BYTES + 4096), Inv, F::MemMax);
    rejects(with(&|c| c.mem_max_bytes = MEM_LIMIT_BYTES + CHUNK_BYTES), Inv, F::MemMax);
    rejects(with(&|c| c.mem_max_bytes = u64::MAX), Inv, F::MemMax);
    rejects(with(&|c| c.mem_possible_bytes = 0), Inv, F::MemPossible);
    rejects(with(&|c| c.mem_possible_bytes = c.mem_max_bytes - CHUNK_BYTES), Inv, F::MemPossible);
    rejects(with(&|c| c.mem_possible_bytes = MEM_LIMIT_BYTES + CHUNK_BYTES), Inv, F::MemPossible);
    rejects(with(&|c| c.mem_possible_bytes = u64::MAX - CHUNK_BYTES + 1), Inv, F::MemPossible);
    rejects(with(&|c| c.vcpu_possible = 0), Inv, F::VcpuPossible);
    rejects(with(&|c| c.vcpu_possible = MAX_VCPUS + 1), Inv, F::VcpuPossible);
    rejects(with(&|c| c.vcpu_possible = u16::MAX), Inv, F::VcpuPossible);
    rejects(with(&|c| c.vcpu_online = 0), Inv, F::VcpuOnline);
    rejects(with(&|c| c.vcpu_online = c.vcpu_possible + 1), Inv, F::VcpuOnline);
    rejects(with(&|c| c.budget.period_us = PERIOD_MIN_US - 1), Inv, F::CpuPeriod);
    rejects(with(&|c| c.budget.period_us = PERIOD_MAX_US + 1), Inv, F::CpuPeriod);
    rejects(with(&|c| c.budget.period_us = 0), Inv, F::CpuPeriod);
    rejects(with(&|c| c.budget.quota_us = 0), Inv, F::CpuQuota);
    // 2 vCPUs: less than 100 us each
    rejects(with(&|c| c.budget.quota_us = 2 * BUDGET_MIN_US - 1), Inv, F::CpuQuota);
    // 2 vCPUs: more than one full core each
    rejects(with(&|c| c.budget.quota_us = 2 * c.budget.period_us + 2), Inv, F::CpuQuota);
    rejects(with(&|c| c.budget.quota_us = u32::MAX), Inv, F::CpuQuota);
    rejects(with(&|c| c.disk_ring = RING_NONE), Inv, F::DiskRing);
    rejects(with(&|c| c.net_ring = c.disk_ring), Inv, F::NetRing);
    rejects(with(&|c| c.disk2_ring = c.disk_ring), Inv, F::Disk2Ring);
    rejects(with(&|c| c.disk2_ring = c.net_ring), Inv, F::Disk2Ring);
    rejects(
        with(&|c| {
            c.boot_mode = BootMode::Snapshot;
        }),
        Inv,
        F::BootArg,
    );
    // 1.3: the console ring is 0 or PRESENT | window, and not a window of another ring of the VM
    rejects(with(&|c| c.console_ring = 9), Inv, F::ConsoleRing);
    rejects(with(&|c| c.console_ring = CONSOLE_RING_PRESENT | c.disk_ring), Inv, F::ConsoleRing);
    rejects(with(&|c| c.console_ring = CONSOLE_RING_PRESENT | c.net_ring), Inv, F::ConsoleRing);
    rejects(
        with(&|c| {
            c.disk2_ring = 9;
            c.console_ring = CONSOLE_RING_PRESENT | 9;
        }),
        Inv,
        F::ConsoleRing,
    );

    // boundaries that are valid
    let valid: [&dyn Fn(&mut Create); 18] = [
        &|c| c.mem_max_bytes = CHUNK_BYTES,
        &|c| {
            c.mem_max_bytes = MEM_LIMIT_BYTES;
            c.mem_possible_bytes = MEM_LIMIT_BYTES;
        },
        &|c| c.vcpu_online = c.vcpu_possible,
        &|c| {
            c.vcpu_possible = MAX_VCPUS;
            c.vcpu_online = MAX_VCPUS;
            c.budget = Budget { quota_us: 64 * BUDGET_MIN_US, period_us: PERIOD_MIN_US };
        },
        &|c| c.budget = Budget { quota_us: 2 * PERIOD_MAX_US, period_us: PERIOD_MAX_US },
        &|c| c.net_ring = RING_NONE,
        &|c| {
            c.boot_mode = BootMode::Snapshot;
            c.boot_arg = 0;
        },
        &|c| c.pci_dev = 0,
        &|c| c.pci_dev = PCI_DEV_PRESENT,
        &|c| c.pci_dev = PCI_DEV_PRESENT | 0xFFFF,
        // 1.3: no console, a console on window 0, the largest window number; any profile hash
        &|c| c.console_ring = 0,
        &|c| c.console_ring = CONSOLE_RING_PRESENT,
        &|c| c.console_ring = CONSOLE_RING_PRESENT | 0x7FFF_FFFF,
        &|c| c.cpu_profile = 0,
        &|c| c.cpu_profile = u64::MAX,
        // 1.6: unknown time, any time at all
        &|c| c.wall_clock_ns = 0,
        &|c| c.wall_clock_ns = u64::MAX,
        // zero addresses: the filter is not armed (a golden-snapshot wake)
        &|c| {
            c.guest_mac = [0; 6];
            c.guest_ip4 = [0; 4];
        },
    ];
    for f in valid {
        let req = with(f);
        assert_eq!(parse(&req.encode()), Ok(req));
    }

    // raw bytes the typed encoder cannot produce
    let good = with(&|_| {}).encode();
    let raw_rejects = |at: usize, bytes: &[u8], status: Status, field: Field| {
        let mut m = good;
        m[at..at + bytes.len()].copy_from_slice(bytes);
        let rej = parse(&m).unwrap_err();
        assert_eq!((rej.status, rej.detail), (status, field.wire()), "offset {at}");
    };
    raw_rejects(68, &[0], Inv, F::BootMode);
    raw_rejects(68, &[3], Inv, F::BootMode);
    raw_rejects(69, &[1], Status::ReservedNonZero, F::Reserved);
    // 84: pci_dev (1.2) — a BDF without the "present" bit, a segment, a stray bit
    raw_rejects(84, &[0x38, 0, 0, 0], Inv, F::PciDev);
    raw_rejects(84, &[0x38, 0, 1, 0x80], Inv, F::PciDev);
    raw_rejects(84, &[0, 0, 0, 0x40], Inv, F::PciDev);
    raw_rejects(102, &[1], Status::ReservedNonZero, F::Reserved);
    // 120..128: wall_clock_ns since 1.6 (any value valid)
    // the authentication area is reserved in 1.0
    raw_rejects(128, &[1], Status::ReservedNonZero, F::Reserved);
    raw_rejects(192, &[0xFF; 64], Status::ReservedNonZero, F::Reserved);
    raw_rejects(255, &[0x80], Status::ReservedNonZero, F::Reserved);
    raw_rejects(14, &[1, 0], Status::ReservedNonZero, F::Flags);
    raw_rejects(16, &[0; 8], Inv, F::VmId);
    raw_rejects(24, &[1], Inv, F::Incarnation);
}

#[test]
fn other_commands_validate_their_fields() {
    use uno_ctl::Field as F;
    use uno_ctl::Status::InvalidArg as Inv;
    let vm = 9;

    // commands that address a VM need an id
    for cmd in [
        Command::Destroy,
        Command::Pause,
        Command::Resume,
        Command::Restore(Restore::plain(false, 1)),
        Command::SetBudget(Budget { quota_us: 1000, period_us: 1000 }),
        Command::BalloonTarget { target_bytes: CHUNK_BYTES },
        Command::SetVcpus { vcpu_online: 1 },
        Command::SetMemMax { mem_max_bytes: CHUNK_BYTES },
        Command::Power { action: PowerAction::AcpiButton, grace_ms: 0 },
        Command::SetGuestAddr { guest_mac: [0; 6], guest_ip4: [0; 4] },
    ] {
        rejects(Request { hdr: hdr(1, 0), cmd }, Inv, F::VmId);
        assert!(parse(&Request { hdr: hdr(1, vm), cmd }.encode()).is_ok(), "{cmd:?}");
    }
    // commands that address nothing must not carry an id or an incarnation
    for cmd in [Command::Hello, Command::List { cursor: 0 }, Command::Event] {
        rejects(Request { hdr: hdr(1, vm), cmd }, Inv, F::VmId);
        rejects(Request { hdr: Header { incarnation: 1, ..hdr(1, 0) }, cmd }, Inv, F::Incarnation);
    }
    rejects(Request { hdr: Header { incarnation: 1, ..hdr(1, 0) }, cmd: Command::Stats }, Inv, F::Incarnation);

    let snap = |s: Snapshot| Request { hdr: hdr(1, vm), cmd: Command::Snapshot(s) };
    let base = Snapshot { resume_after: false, incremental: false, snapshot_handle: 5, parent_handle: 0 };
    assert!(parse(&snap(base).encode()).is_ok());
    rejects(snap(Snapshot { snapshot_handle: 0, ..base }), Inv, F::SnapshotHandle);
    rejects(snap(Snapshot { parent_handle: 4, ..base }), Inv, F::ParentHandle);
    rejects(snap(Snapshot { incremental: true, ..base }), Inv, F::ParentHandle);
    rejects(snap(Snapshot { incremental: true, parent_handle: 5, ..base }), Inv, F::ParentHandle);

    rejects(
        Request { hdr: hdr(1, vm), cmd: Command::Restore(Restore::plain(true, 0)) },
        Inv,
        F::SnapshotHandle,
    );

    let budget = |q, p| Request { hdr: hdr(1, vm), cmd: Command::SetBudget(Budget { quota_us: q, period_us: p }) };
    rejects(budget(1000, PERIOD_MIN_US - 1), Inv, F::CpuPeriod);
    rejects(budget(1000, PERIOD_MAX_US + 1), Inv, F::CpuPeriod);
    rejects(budget(BUDGET_MIN_US - 1, 1000), Inv, F::CpuQuota);
    rejects(budget(0, 1000), Inv, F::CpuQuota);

    for bad in [0, 1, CHUNK_BYTES - 1, CHUNK_BYTES + 1, MEM_LIMIT_BYTES + CHUNK_BYTES, u64::MAX] {
        rejects(Request { hdr: hdr(1, vm), cmd: Command::BalloonTarget { target_bytes: bad } }, Inv, F::BalloonTarget);
        rejects(Request { hdr: hdr(1, vm), cmd: Command::SetMemMax { mem_max_bytes: bad } }, Inv, F::MemMax);
    }
    for bad in [0, MAX_VCPUS + 1, u16::MAX] {
        rejects(Request { hdr: hdr(1, vm), cmd: Command::SetVcpus { vcpu_online: bad } }, Inv, F::VcpuOnline);
    }

    let fork = |f: &dyn Fn(&mut Fork)| {
        let mut k = Fork {
            child_paused: false,
            child_id: vm + 1,
            disk_ring: 1,
            net_ring: 2,
            disk2_ring: RING_NONE,
            guest_mac: [0; 6],
            guest_ip4: [0; 4],
        };
        f(&mut k);
        Request { hdr: hdr(1, vm), cmd: Command::Fork(k) }
    };
    assert!(parse(&fork(&|_| {}).encode()).is_ok());
    rejects(fork(&|k| k.child_id = 0), Inv, F::ChildId);
    rejects(fork(&|k| k.child_id = vm), Inv, F::ChildId);
    rejects(fork(&|k| k.disk_ring = RING_NONE), Inv, F::DiskRing);
    rejects(fork(&|k| k.net_ring = 1), Inv, F::NetRing);

    let dirty = |op, handle| Request { hdr: hdr(1, vm), cmd: Command::DirtyLog(DirtyLog { op, handle }) };
    assert!(parse(&dirty(DirtyOp::Start, 0).encode()).is_ok());
    assert!(parse(&dirty(DirtyOp::Stop, 0).encode()).is_ok());
    rejects(dirty(DirtyOp::Start, 1), Inv, F::SnapshotHandle);
    rejects(dirty(DirtyOp::FetchAndClear, 0), Inv, F::SnapshotHandle);
    let mut m = dirty(DirtyOp::Start, 0).encode();
    m[32] = 9;
    assert_eq!(parse(&m).unwrap_err().detail, F::DirtyOp.wire());

    // 1.3: POWER
    let power = |action, grace_ms| Request { hdr: hdr(1, vm), cmd: Command::Power { action, grace_ms } };
    for grace in [0, 1, POWER_GRACE_MAX_MS] {
        assert!(parse(&power(PowerAction::AcpiButton, grace).encode()).is_ok());
    }
    rejects(power(PowerAction::AcpiButton, POWER_GRACE_MAX_MS + 1), Inv, F::PowerGrace);
    rejects(power(PowerAction::CtrlAltDel, u32::MAX), Inv, F::PowerGrace);
    for action in [0u8, 3, 0xFF] {
        let mut m = power(PowerAction::AcpiButton, 0).encode();
        m[32] = action;
        assert_eq!(parse(&m).unwrap_err().detail, F::PowerAction.wire(), "action {action}");
    }
    for at in [33, 34, 35] {
        let mut m = power(PowerAction::AcpiButton, 0).encode();
        m[at] = 1;
        assert_eq!(parse(&m).unwrap_err().status, Status::ReservedNonZero, "offset {at}");
    }

    // 1.3: SET_GUEST_ADDR — unicast addresses or zero (not filtered by that address)
    let addr = |guest_mac, guest_ip4| Request { hdr: hdr(1, vm), cmd: Command::SetGuestAddr { guest_mac, guest_ip4 } };
    for (mac, ip) in [
        ([0; 6], [0; 4]),
        ([2, 0, 0, 0, 0, 1], [0; 4]),
        ([0; 6], [10, 0, 0, 1]),
        ([0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], [223, 255, 255, 254]),
    ] {
        assert!(parse(&addr(mac, ip).encode()).is_ok(), "{mac:?} {ip:?}");
    }
    for mac in [[1, 0, 0, 0, 0, 0], [0xFF; 6], [0x33, 0x33, 0, 0, 0, 1]] {
        rejects(addr(mac, [10, 0, 0, 1]), Inv, F::GuestMac);
    }
    for ip in [[0, 0, 0, 1], [127, 0, 0, 1], [224, 0, 0, 1], [255, 255, 255, 255], [240, 1, 2, 3]] {
        rejects(addr([2, 0, 0, 0, 0, 1], ip), Inv, F::GuestIp4);
    }
    let mut m = addr([2, 0, 0, 0, 0, 1], [10, 0, 0, 1]).encode();
    m[38] = 1;
    assert_eq!(parse(&m).unwrap_err().status, Status::ReservedNonZero);

    // unknown flag bits are refused for every command
    for req in samples() {
        let mut m = req.encode();
        m[15] |= 0x80;
        let rej = parse(&m).unwrap_err();
        assert_eq!((rej.status, rej.detail), (Status::ReservedNonZero, F::Flags.wire()), "{:?}", req.cmd.opcode());
    }
}

#[test]
fn budget_is_split_per_vcpu() {
    let b = Budget { quota_us: 200_000, period_us: 100_000 };
    assert_eq!(b.per_vcpu_us(2), Some(100_000));
    assert_eq!(b.per_vcpu_us(4), Some(50_000));
    assert_eq!(b.per_vcpu_us(3), Some(66_666), "rounded down: never more than the quota in total");
    assert_eq!(b.per_vcpu_us(1), None, "one vCPU cannot use two cores");
    assert_eq!(b.per_vcpu_us(0), None);
    assert_eq!(Budget { quota_us: 6399, period_us: 1000 }.per_vcpu_us(64), None, "below 100 us each");
    assert_eq!(Budget { quota_us: 6400, period_us: 1000 }.per_vcpu_us(64), Some(100));
    assert_eq!(Budget { quota_us: 500, period_us: 999 }.per_vcpu_us(1), None);
    assert_eq!(Budget { quota_us: u32::MAX, period_us: PERIOD_MAX_US }.per_vcpu_us(64), None);
}

fn sample_responses() -> Vec<Response> {
    let mut list = ListPage::EMPTY;
    list.next_cursor = 77;
    for i in 0..LIST_MAX as u64 {
        assert!(list.push(ListEntry {
            vm_id: 100 + i,
            incarnation: 1000 + i,
            state: VmState::ALL[i as usize % VmState::ALL.len()],
            stop_reason: StopReason::ALL[i as usize % StopReason::ALL.len()],
            vcpu_online: i as u16 + 1,
        }));
    }
    assert!(!list.push(ListEntry::EMPTY), "a full page takes no more");
    let mut events = EventPage::EMPTY;
    for i in 0..EVENT_MAX as u64 {
        assert!(events.push(EventRecord {
            vm_id: i,
            incarnation: 50 + i,
            kind: EventKind::ALL[i as usize % EventKind::ALL.len()],
            code: i as u16,
            count: 1 + i as u32,
            arg: 0xDEAD_0000 + i,
        }));
    }
    assert!(!events.push(EventRecord::EMPTY));
    assert!(!events.has_room());
    vec![
        Response::ok(1, Opcode::Destroy.wire()),
        Response::error(2, 0x7777, Status::UnknownCmd, 0),
        Response { events_pending: 3, incarnation: 9, ..Response::error(3, Opcode::Pause.wire(), Status::BadState, 6) },
        Response {
            body: Body::Hello(Hello {
                req_size: 256,
                rsp_size: 256,
                max_vcpus: 64,
                max_vms: 256,
                ring_windows: 1024,
                chunk_bytes: CHUNK_BYTES,
                features: FEATURE_SET_VCPUS | FEATURE_SET_MEM_MAX,
            }),
            ..Response::ok(4, Opcode::Hello.wire())
        },
        Response {
            incarnation: 42,
            body: Body::Created { meta_bytes: 12 * CHUNK_BYTES },
            ..Response::ok(5, Opcode::Create.wire())
        },
        Response {
            incarnation: 42,
            body: Body::VmStats(VmStats {
                state: VmState::Running,
                stop_reason: StopReason::None,
                last_op: Opcode::Restore.wire(),
                last_op_status: OP_DONE,
                vcpu_online: 2,
                vcpu_possible: 8,
                tenant: 0x1111_2222_3333_4444,
                mem_ram_bytes: 0x0101_0000_0000,
                mem_meta_bytes: 0x0202_0000,
                mem_max_bytes: 0x0303_0000_0000,
                mem_possible_bytes: 0x0404_0000_0000,
                balloon_target_bytes: 0x0505_0000_0000,
                cpu_consumed_us: 0x0606_0606_0606,
                cpu_throttled: 0x0707,
                budget: Budget { quota_us: 200_000, period_us: 100_000 },
                last_op_arg: 0x0808,
                vcpu_target: 0x0909,
                mem_target_bytes: 0x0a0a_0000_0000,
                pci_dev: PCI_DEV_PRESENT | 0x0038,
                iommu_faults: 0x0b0b,
                console_ring: CONSOLE_RING_PRESENT | 0x0c0c,
                power_pending: Some(PowerAction::AcpiButton),
                cpu_profile: 0x0d0d_0d0d_0d0d_0d0d,
                guest_mac: [2, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e],
                guest_ip4: [10, 0x0f, 0x0f, 0x0f],
                stop_arg: 0x1010_1010,
                identity_mask: 0xF,
                identity_applied: 0x3,
                identity_code: IDENTITY_DONE_UNSUPPORTED,
                identity_state: IDENTITY_DONE,
            }),
            ..Response::ok(6, Opcode::Stats.wire())
        },
        Response {
            body: Body::NodeStats(NodeStats {
                slots_total: 256,
                vms_live: 90,
                vms_destroying: 2,
                vms_quarantined: 1,
                cores: 32,
                pool_total_bytes: 188 * GIB,
                pool_free_bytes: 77 * GIB,
                committed_bytes: 210 * GIB,
                commit_limit_bytes: 235 * GIB,
                cpu_committed_ppm: 123_456_789,
                rate_limited: 5,
                events_coalesced: 6,
                creates_total: 7,
                iommu_events: 8,
            }),
            ..Response::ok(7, Opcode::Stats.wire())
        },
        Response { more: true, body: Body::List(list), ..Response::ok(8, Opcode::List.wire()) },
        Response { body: Body::List(ListPage::EMPTY), ..Response::ok(9, Opcode::List.wire()) },
        Response { more: true, events_pending: 11, body: Body::Events(events), ..Response::ok(10, Opcode::Event.wire()) },
        Response { body: Body::Events(EventPage::EMPTY), ..Response::ok(11, Opcode::Event.wire()) },
    ]
}

#[test]
fn every_response_round_trips() {
    for rsp in sample_responses() {
        let raw = rsp.encode();
        assert_eq!(raw.len(), RSP_SIZE);
        assert_eq!(Response::decode(&raw), Ok(rsp));
    }
}

#[test]
fn response_layout_matches_the_spec() {
    let all = sample_responses();

    // header, on an error response
    let b = all[2].encode();
    assert_eq!(&b[0..4], b"UCTR");
    assert_eq!(u16_at(&b, 4), VERSION_MAJOR);
    assert_eq!(u16_at(&b, 6), VERSION_MINOR);
    assert_eq!(u32_at(&b, 8), 3, "seq");
    assert_eq!(u16_at(&b, 12), Status::BadState.wire());
    assert_eq!(u16_at(&b, 14), 0x12, "opcode echo");
    assert_eq!(u32_at(&b, 16), 6, "detail");
    assert_eq!(u16_at(&b, 20), 3, "events_pending");
    assert_eq!(u16_at(&b, 22), 0, "flags");
    assert_eq!(u64_at(&b, 24), 9, "incarnation");
    assert!(b[32..].iter().all(|&x| x == 0), "an error carries no payload");

    // HELLO
    let b = all[3].encode();
    assert_eq!((u16_at(&b, 32), u16_at(&b, 34), u16_at(&b, 36), u16_at(&b, 38)), (256, 256, 64, 0));
    assert_eq!((u32_at(&b, 40), u32_at(&b, 44)), (256, 1024));
    assert_eq!((u64_at(&b, 48), u64_at(&b, 56)), (CHUNK_BYTES, 3), "features: SET_VCPUS | SET_MEM_MAX");

    // CREATE
    let b = all[4].encode();
    assert_eq!(u64_at(&b, 24), 42);
    assert_eq!(u64_at(&b, 32), 12 * CHUNK_BYTES);

    // STATS, one VM
    let b = all[5].encode();
    assert_eq!(u32_at(&b, 32), 1, "scope = VM");
    assert_eq!((b[36], b[37]), (VmState::Running.wire(), 0));
    assert_eq!(u16_at(&b, 38), 0x21);
    assert_eq!(u32_at(&b, 40), OP_DONE);
    assert_eq!((u16_at(&b, 44), u16_at(&b, 46)), (2, 8));
    assert_eq!(u64_at(&b, 48), 0x1111_2222_3333_4444);
    assert_eq!(u64_at(&b, 56), 0x0101_0000_0000);
    assert_eq!(u64_at(&b, 64), 0x0202_0000);
    assert_eq!(u64_at(&b, 72), 0x0303_0000_0000);
    assert_eq!(u64_at(&b, 80), 0x0404_0000_0000);
    assert_eq!(u64_at(&b, 88), 0x0505_0000_0000);
    assert_eq!(u64_at(&b, 96), 0x0606_0606_0606);
    assert_eq!(u64_at(&b, 104), 0x0707);
    assert_eq!((u32_at(&b, 112), u32_at(&b, 116)), (200_000, 100_000));
    assert_eq!(u64_at(&b, 120), 0x0808);
    // 1.1, in the former reserve
    assert_eq!(u16_at(&b, 128), 0x0909, "vcpu_target");
    assert!(b[130..136].iter().all(|&x| x == 0));
    assert_eq!(u64_at(&b, 136), 0x0a0a_0000_0000, "mem_target_bytes");
    // 1.2
    assert_eq!((u32_at(&b, 144), u32_at(&b, 148)), (0x8000_0038, 0x0b0b), "pci_dev, iommu_faults (1.2)");
    // 1.3
    assert_eq!(u32_at(&b, 152), 0x8000_0c0c, "console_ring");
    assert_eq!(b[156], 1, "power_pending: ACPI button");
    assert_eq!(&b[157..160], &[0, 0, 0]);
    assert_eq!(u64_at(&b, 160), 0x0d0d_0d0d_0d0d_0d0d, "cpu_profile");
    assert_eq!(&b[168..174], &[2, 0x0e, 0x0e, 0x0e, 0x0e, 0x0e], "guest_mac");
    assert_eq!(&b[174..176], &[0, 0]);
    assert_eq!(&b[176..180], &[10, 0x0f, 0x0f, 0x0f], "guest_ip4");
    assert_eq!(&b[180..184], &[0, 0, 0, 0]);
    assert_eq!(u64_at(&b, 184), 0x1010_1010, "stop_arg");
    assert_eq!(u32_at(&b, 192), 0xF, "identity_mask (1.4)");
    assert_eq!(u32_at(&b, 196), 0x3, "identity_applied (1.4)");
    assert_eq!(u16_at(&b, 200), 2, "identity_code (1.4)");
    assert_eq!(b[202], 2, "identity_state (1.4)");
    assert!(b[203..].iter().all(|&x| x == 0));

    // STATS, node
    let b = all[6].encode();
    assert_eq!(u32_at(&b, 32), 2, "scope = node");
    assert_eq!((u32_at(&b, 36), u32_at(&b, 40), u32_at(&b, 44), u32_at(&b, 48), u32_at(&b, 52)), (256, 90, 2, 1, 32));
    assert_eq!(u64_at(&b, 56), 188 * GIB);
    assert_eq!(u64_at(&b, 64), 77 * GIB);
    assert_eq!(u64_at(&b, 72), 210 * GIB);
    assert_eq!(u64_at(&b, 80), 235 * GIB);
    assert_eq!(u64_at(&b, 88), 123_456_789);
    assert_eq!((u64_at(&b, 96), u64_at(&b, 104), u64_at(&b, 112)), (5, 6, 7));
    assert_eq!(u64_at(&b, 120), 8, "iommu_events (1.2)");
    assert!(b[128..].iter().all(|&x| x == 0));

    // LIST
    let b = all[7].encode();
    assert_eq!(u16_at(&b, 22), 1, "MORE");
    assert_eq!(u32_at(&b, 32), 77);
    assert_eq!(u16_at(&b, 36), LIST_MAX as u16);
    let e = 40 + 24 * 2;
    assert_eq!((u64_at(&b, e), u64_at(&b, e + 8)), (102, 1002));
    assert_eq!((b[e + 16], b[e + 17]), (VmState::ALL[2].wire(), StopReason::ALL[2].wire()));
    assert_eq!((u16_at(&b, e + 18), u32_at(&b, e + 20)), (3, 0));

    // EVENT
    let b = all[9].encode();
    assert_eq!(u16_at(&b, 32), EVENT_MAX as u16);
    let e = 40 + 32 * 3;
    assert_eq!((u64_at(&b, e), u64_at(&b, e + 8)), (3, 53));
    assert_eq!(u16_at(&b, e + 16), EventKind::ALL[3].wire());
    assert_eq!((u16_at(&b, e + 18), u32_at(&b, e + 20), u64_at(&b, e + 24)), (3, 4, 0xDEAD_0003));
}

#[test]
fn decode_refuses_garbage() {
    let good = sample_responses();
    assert_eq!(Response::decode(&[0u8; RSP_SIZE]), Err(DecodeError::Magic));
    assert_eq!(Response::decode(&good[0].encode()[..RSP_SIZE - 1]), Err(DecodeError::Length));
    assert_eq!(Response::decode(&[0u8; RSP_SIZE + 8]), Err(DecodeError::Length));

    let mut m = good[0].encode();
    m[4] = 2;
    assert_eq!(Response::decode(&m), Err(DecodeError::Version));
    let mut m = good[0].encode();
    m[12] = 200;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "unknown status");
    let mut m = good[0].encode();
    m[22] = 2;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "unknown flag");
    let mut m = good[0].encode();
    m[200] = 1;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "payload where none belongs");

    let mut m = good[7].encode();
    m[36] = LIST_MAX as u8 + 1;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "list count out of range");
    let mut m = good[9].encode();
    m[32] = EVENT_MAX as u8 + 1;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "event count out of range");
    let mut m = good[5].encode();
    m[32] = 9;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "unknown stats scope");
    let mut m = good[5].encode();
    m[36] = 0;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "unknown VM state");
    let mut m = good[5].encode();
    m[156] = 3;
    assert_eq!(Response::decode(&m), Err(DecodeError::Value), "unknown power action");
    for at in [157, 174, 180, 203, 255] {
        let mut m = good[5].encode();
        m[at] = 1;
        assert_eq!(Response::decode(&m), Err(DecodeError::Value), "VM stats reserve at {at}");
    }
    // (1.4) the identity fields must agree with each other
    for (at, v) in [(202, 3), (202, 0), (196, 0x10), (200, 0)] {
        let mut m = good[5].encode();
        m[at] = v;
        assert_eq!(Response::decode(&m), Err(DecodeError::Value), "identity fields: {v} at {at}");
    }
}

#[test]
fn reject_becomes_an_error_response() {
    let mut m = samples()[1].encode();
    m[12..14].copy_from_slice(&0x99u16.to_le_bytes());
    let rej = parse(&m).unwrap_err();
    let rsp = Response::from_reject(&rej);
    assert_eq!((rsp.seq, rsp.opcode, rsp.status, rsp.body), (2, 0x99, Status::UnknownCmd, Body::None));
    assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
}

#[test]
fn versions_1_1_and_1_2_add_and_change_nothing_old() {
    // 1.1: SET_VCPUS, SET_MEM_MAX; 1.2: a PCI device for a VM (uno-vmm P2)
    assert_eq!(VERSION_MAJOR, 1);
    assert_eq!((FEATURE_SET_VCPUS, FEATURE_SET_MEM_MAX, FEATURE_PCI_PASSTHROUGH), (1, 2, 4));
    // the new event kinds take the next numbers; the old ones keep theirs
    assert_eq!((EventKind::VcpusDone.wire(), EventKind::MemDone.wire(), EventKind::IommuFault.wire()), (8, 9, 10));
    assert_eq!(EventKind::ALL.iter().take(10).map(|k| k.wire()).collect::<Vec<_>>(), (1..=10).collect::<Vec<u16>>());
    assert_eq!((Status::DeviceBusy.wire(), Field::PciDev.wire()), (20, 24));
    // a 1.0 / 1.1 client's CREATE (zero at 84): the very same bytes, no device
    let c = Create { pci_dev: 0, console_ring: 0, cpu_profile: 0, wall_clock_ns: 0, ..sample_create() };
    for minor in [0, 1] {
        let old = Request { hdr: Header { ver_minor: minor, seq: 5, vm_id: 9, incarnation: 0 }, cmd: Command::Create(c) };
        let raw = old.encode();
        assert_eq!(u32_at(&raw, 84), 0);
        assert_eq!(parse(&raw), Ok(old));
    }
    // a 1.0 client's SET_VCPUS / SET_MEM_MAX: the very same bytes, the minor is not looked at
    for cmd in [Command::SetVcpus { vcpu_online: 3 }, Command::SetMemMax { mem_max_bytes: 6 * CHUNK_BYTES }] {
        let old = Request { hdr: Header { ver_minor: 0, seq: 5, vm_id: 9, incarnation: 0 }, cmd };
        let raw = old.encode();
        assert_eq!(parse(&raw), Ok(old));
        let new = Request { hdr: Header { ver_minor: 1, ..old.hdr }, cmd }.encode();
        assert_eq!(raw[8..], new[8..], "only the minor differs");
    }
    // SET_VCPUS: u16 at 32, the rest reserved
    let mut raw = Request { hdr: hdr(1, 9), cmd: Command::SetVcpus { vcpu_online: 2 } }.encode();
    assert_eq!(u16_at(&raw, 32), 2);
    raw[34] = 1;
    assert_eq!(parse(&raw).unwrap_err().status, Status::ReservedNonZero);
    // STATS of a VM: the former reserve 130..136 must stay zero
    let rsp = Response {
        body: Body::VmStats(VmStats {
            state: VmState::Running,
            stop_reason: StopReason::None,
            last_op: 0,
            last_op_status: OP_NONE,
            vcpu_online: 4,
            vcpu_possible: 4,
            tenant: 1,
            mem_ram_bytes: 0,
            mem_meta_bytes: 0,
            mem_max_bytes: 0,
            mem_possible_bytes: 0,
            balloon_target_bytes: 0,
            cpu_consumed_us: 0,
            cpu_throttled: 0,
            budget: Budget { quota_us: 1000, period_us: 1000 },
            last_op_arg: 0,
            vcpu_target: 2,
            mem_target_bytes: 4 * CHUNK_BYTES,
            pci_dev: 0,
            iommu_faults: 0,
            console_ring: 0,
            power_pending: None,
            cpu_profile: 0,
            guest_mac: [0; 6],
            guest_ip4: [0; 4],
            stop_arg: 0,
            identity_mask: 0,
            identity_applied: 0,
            identity_code: 0,
            identity_state: IDENTITY_NONE,
        }),
        ..Response::ok(1, Opcode::Stats.wire())
    };
    let mut b = rsp.encode();
    assert_eq!(Response::decode(&b), Ok(rsp));
    b[131] = 1;
    assert_eq!(Response::decode(&b), Err(DecodeError::Value));
}

#[test]
fn version_1_3_adds_and_changes_nothing_old() {
    // POWER, SET_GUEST_ADDR, console ring, CPU profile (B4)
    assert_eq!(VERSION_MAJOR, 1);
    assert_eq!((FEATURE_POWER, FEATURE_GUEST_ADDR, FEATURE_CONSOLE_RING, FEATURE_CPU_PROFILE), (8, 16, 32, 64));
    assert_eq!(FEATURES_KNOWN & 0x7F, 0x7F);
    assert_eq!((Opcode::Power.wire(), Opcode::SetGuestAddr.wire()), (0x14, 0x34));
    assert_eq!(EventKind::PowerDone.wire(), 11);
    assert_eq!(EventKind::ALL.iter().map(|k| k.wire()).take(11).collect::<Vec<_>>(), (1..=11).collect::<Vec<u16>>());
    assert_eq!((StopReason::CpuProfile.wire(), StopReason::PowerForced.wire()), (7, 8));
    assert_eq!(StopReason::ALL.iter().map(|k| k.wire()).collect::<Vec<_>>(), (0..=8).collect::<Vec<u8>>());
    assert_eq!(
        Field::ALL.iter().map(|f| f.wire()).skip(25).take(6).collect::<Vec<_>>(),
        vec![25, 26, 27, 28, 29, 30],
        "console_ring, cpu_profile, power action, grace, guest_mac, guest_ip4"
    );
    assert_eq!(Status::ALL.len(), 21, "no new status: 1.3 refusals reuse the old ones");

    // a 1.2 client's CREATE (zero at 108..120): the same bytes mean no console and the node's profile
    let c = Create { console_ring: 0, cpu_profile: 0, wall_clock_ns: 0, ..sample_create() };
    for minor in [0, 1, 2] {
        let old = Request { hdr: Header { ver_minor: minor, seq: 5, vm_id: 9, incarnation: 0 }, cmd: Command::Create(c) };
        let raw = old.encode();
        assert!(raw[108..].iter().all(|&x| x == 0));
        let back = parse(&raw).unwrap();
        assert_eq!(back, old);
        let Command::Create(b) = back.cmd else { panic!() };
        assert_eq!((b.console_window(), b.cpu_profile), (None, 0));
    }
    // a 1.3 client at a 1.2 manager: its CREATE with a console is refused there (reserve not zero),
    // its POWER and SET_GUEST_ADDR are unknown commands there — never silently ignored
    let raw = Request { hdr: hdr(1, 9), cmd: Command::Create(sample_create()) }.encode();
    assert!(raw[108..120].iter().any(|&x| x != 0));

    // the refusal reason of a CPU profile: class in the top byte, detail below
    let r = cpu_refused_cpuid(0x0000_0007, 0, 1, 5); // leaf 7 EBX bit 5: AVX2
    assert_eq!(cpu_refused_class(r), CPU_REFUSED_CPUID);
    assert_eq!(r, 0x0500_0000_0700_0105);
    let r = cpu_refused_cpuid(0x8000_0001, 0, 2, 6);
    assert_eq!(r, 0x0580_0000_0100_0206, "an extended leaf fits");
    let r = cpu_refused_tsc(CPU_REFUSED_TSC_NO_SCALING, 2_100_000, 3_000_000);
    assert_eq!(cpu_refused_class(r), CPU_REFUSED_TSC_NO_SCALING);
    assert_eq!(((r >> 28) & 0xFFF_FFFF, r & 0xFFF_FFFF), (2_100_000, 3_000_000));
    let r = cpu_refused_tsc(CPU_REFUSED_TSC_RATIO, u32::MAX, 1);
    assert_eq!(((r >> 28) & 0xFFF_FFFF, r & 0xFFF_FFFF), ((1 << 28) - 1, 1), "saturates");
    assert_eq!(cpu_refused_class(r), CPU_REFUSED_TSC_RATIO);
    assert_eq!(cpu_refused(CPU_REFUSED_VENDOR, u64::MAX) >> 56, 4, "detail cannot spill into the class");
    let classes = [
        CPU_REFUSED_UNKNOWN,
        CPU_REFUSED_HASH,
        CPU_REFUSED_NOT_THIS_VM,
        CPU_REFUSED_VENDOR,
        CPU_REFUSED_CPUID,
        CPU_REFUSED_XSAVE_SIZE,
        CPU_REFUSED_XSAVE_LAYOUT,
        CPU_REFUSED_ADDR_BITS,
        CPU_REFUSED_TSC_NO_SCALING,
        CPU_REFUSED_TSC_RATIO,
    ];
    assert_eq!(classes.to_vec(), (1..=10).collect::<Vec<u8>>());
}

#[test]
fn version_1_4_adds_and_changes_nothing_old() {
    use uno_ctl::Field as F;
    use uno_ctl::Status::{InvalidArg as Inv, ReservedNonZero as Rsv};
    // clones with a fresh identity (I1, docs/CLONE_IDENTITY.md)
    assert_eq!(VERSION_MAJOR, 1);
    assert!(VERSION_MINOR >= 4);
    assert_eq!((FEATURE_FRESH_IDENTITY, FEATURES_KNOWN & 0xFF), (128, 0xFF));
    assert_eq!((RESTORE_F_FRESH_IDENTITY, RESTORE_FLAGS_KNOWN), (2, 3));
    assert_eq!((IDENTITY_MAC, IDENTITY_MACHINE_ID, IDENTITY_DHCP, IDENTITY_SSH_HOST_KEYS), (1, 2, 4, 8));
    assert_eq!(IDENTITY_MASK_KNOWN, 0xF);
    assert_eq!((IDENTITY_DONE_APPLIED, IDENTITY_DONE_NO_AGENT, IDENTITY_DONE_UNSUPPORTED), (0, 1, 2));
    assert_eq!((IDENTITY_NONE, IDENTITY_IN_PROGRESS, IDENTITY_DONE), (0, 1, 2));
    assert_eq!(EventKind::IdentityDone.wire(), 12);
    assert_eq!(EventKind::ALL.iter().map(|k| k.wire()).collect::<Vec<_>>(), (1..=12).collect::<Vec<u16>>());
    assert_eq!(Field::IdentityMask.wire(), 31);
    assert!(Field::ALL.iter().map(|f| f.wire()).eq(0..Field::ALL.len() as u32), "0 is `none`");
    assert!(Field::ALL.len() >= 32);
    assert_eq!(Status::ALL.len(), 21, "no new status: 1.4 refusals reuse the old ones");
    assert_eq!(StopReason::ALL.len(), 9, "no new stop reason: an agent that does not answer stops nothing");
    assert_eq!(
        Opcode::ALL.iter().filter(|o| o.wire() != 0x24).count(),
        18,
        "no new command in 1.4: the identity is a property of the clone's birth"
    );

    // a 1.3 client's RESTORE: zeros from byte 40, the same bytes mean the same (an exact copy)
    let vm = 9;
    let plain = Restore::plain(true, 0x51);
    assert!(!plain.fresh());
    for minor in [0, 1, 2, 3] {
        let h = Header { ver_minor: minor, seq: 5, vm_id: vm, incarnation: 0 };
        let old = Request { hdr: h, cmd: Command::Restore(plain) };
        let raw = old.encode();
        assert_eq!(u16_at(&raw, 14), RESTORE_F_LAZY);
        assert!(raw[40..].iter().all(|&x| x == 0));
        assert_eq!(parse(&raw).unwrap(), old);
    }
    // a 1.4 client's fresh clone at a 1.3 manager: the flag is unknown there, never silently ignored
    let mac = [0x02, 0, 10, 30, 0, 7];
    let fresh = Restore { lazy: false, snapshot_handle: 0x51, guest_mac: mac, identity_mask: IDENTITY_MASK_KNOWN };
    assert!(fresh.fresh());
    let raw = Request { hdr: hdr(1, vm), cmd: Command::Restore(fresh) }.encode();
    assert_eq!(u16_at(&raw, 14), RESTORE_F_FRESH_IDENTITY);
    assert_eq!(&raw[40..46], &mac);
    assert_eq!(u32_at(&raw, 48), 0xF);
    assert_eq!(parse(&raw).unwrap().cmd, Command::Restore(fresh));

    // the rules of the new fields (CLONE_IDENTITY §2.1)
    let restore = |r: Restore| Request { hdr: hdr(1, vm), cmd: Command::Restore(r) };
    let raw_rejects = |mut raw: [u8; REQ_SIZE], f: &dyn Fn(&mut [u8; REQ_SIZE]), status: Status, field: Field| {
        f(&mut raw);
        let rej = parse(&raw).expect_err("must be refused");
        assert_eq!((rej.status, rej.detail), (status, field.wire()));
    };
    let plain_raw = restore(plain).encode();
    // without the flag the 1.4 fields are reserve
    raw_rejects(plain_raw, &|m| m[48] = 0x2, Rsv, F::IdentityMask);
    raw_rejects(plain_raw, &|m| m[40..46].copy_from_slice(&mac), Rsv, F::GuestMac);
    assert_eq!(restore(Restore { guest_mac: mac, ..plain }).encode()[14], RESTORE_F_LAZY as u8, "no mask: no flag");
    rejects(restore(Restore { guest_mac: mac, ..plain }), Rsv, F::GuestMac);
    // with the flag: something to do, known bits only, the MAC and its bit agree, unicast
    raw_rejects(plain_raw, &|m| m[14] |= RESTORE_F_FRESH_IDENTITY as u8, Inv, F::IdentityMask);
    rejects(restore(Restore { identity_mask: IDENTITY_MAC, ..plain }), Inv, F::IdentityMask);
    rejects(restore(Restore { guest_mac: mac, identity_mask: IDENTITY_SSH_HOST_KEYS, ..plain }), Inv, F::IdentityMask);
    rejects(restore(Restore { guest_mac: mac, identity_mask: 0x1F, ..plain }), Rsv, F::IdentityMask);
    rejects(restore(Restore { guest_mac: [0x03, 0, 10, 30, 0, 7], identity_mask: 0xF, ..plain }), Inv, F::GuestMac);
    rejects(restore(Restore { guest_mac: [0xFF; 6], identity_mask: 0x1, ..plain }), Inv, F::GuestMac);
    raw_rejects(raw, &|m| m[46] = 1, Rsv, F::Reserved);
    raw_rejects(raw, &|m| m[52] = 1, Rsv, F::Reserved);
    raw_rejects(raw, &|m| m[14] |= 4, Rsv, F::Flags);
    for ok in [
        Restore { guest_mac: mac, identity_mask: IDENTITY_MAC, ..plain },
        Restore { identity_mask: IDENTITY_MACHINE_ID | IDENTITY_SSH_HOST_KEYS, ..plain },
        Restore { identity_mask: IDENTITY_DHCP, ..plain },
    ] {
        let back = parse(&restore(ok).encode()).unwrap();
        assert_eq!(back.cmd, Command::Restore(ok));
        check_request(&back).unwrap();
    }

    // a 1.3 manager's STATS (zeros at 192..256) decodes: no identity change
    let s = VmStats {
        identity_mask: 0,
        identity_applied: 0,
        identity_code: 0,
        identity_state: IDENTITY_NONE,
        ..match sample_responses()[5].body {
            Body::VmStats(s) => s,
            _ => panic!(),
        }
    };
    let rsp = Response { body: Body::VmStats(s), ..Response::ok(6, Opcode::Stats.wire()) };
    let raw = rsp.encode();
    assert!(raw[192..].iter().all(|&x| x == 0));
    assert_eq!(Response::decode(&raw), Ok(rsp));
    // an identity change under way, then over
    for (state, applied, code) in [(IDENTITY_IN_PROGRESS, 0, 0), (IDENTITY_DONE, 0x1, IDENTITY_DONE_NO_AGENT)] {
        let s =
            VmStats { identity_mask: 0xF, identity_applied: applied, identity_code: code, identity_state: state, ..s };
        let rsp = Response { body: Body::VmStats(s), ..Response::ok(6, Opcode::Stats.wire()) };
        assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
    }
}

#[test]
fn version_1_5_adds_and_changes_nothing_old() {
    use uno_ctl::Field as F;
    use uno_ctl::Status::{InvalidArg as Inv, ReservedNonZero as Rsv};
    // SNAPSHOT_DROP and the drain deadline of SNAPSHOT (snapshot tail, UNO_CTL.md §5.4, §5.10)
    assert_eq!(VERSION_MAJOR, 1);
    assert!(VERSION_MINOR >= 5);
    assert_eq!((FEATURE_SNAPSHOT_DROP, FEATURES_KNOWN & 0x1FF), (256, 0x1FF));
    assert_eq!(Opcode::SnapshotDrop.wire(), 0x24);
    assert_eq!(Opcode::ALL.len(), 19);
    assert_eq!((SNAPSHOT_DONE_OK, SNAPSHOT_DONE_FAILED, SNAPSHOT_DONE_DRAIN_TIMEOUT), (0, 1, 2));
    assert_eq!(EventKind::ALL.len(), 12, "no new event: a timed-out drain is a SNAPSHOT_DONE code");
    assert_eq!(Status::ALL.len(), 21, "no new status: 1.5 refusals reuse the old ones");
    assert_eq!(Field::ALL.iter().filter(|f| f.wire() <= 31).count(), 32, "no new field: the handle is SNAPSHOT's");

    // the rules: node-wide (vm_id 0, incarnation 0), no flags, a handle, zeros after it
    let drop = |vm_id, handle| Request {
        hdr: Header { ver_minor: VERSION_MINOR, seq: 3, vm_id, incarnation: 0 },
        cmd: Command::SnapshotDrop { snapshot_handle: handle },
    };
    for h in [1, 0xD20F, u64::MAX] {
        let back = parse(&drop(0, h).encode()).unwrap();
        assert_eq!(back.cmd, Command::SnapshotDrop { snapshot_handle: h });
        check_request(&back).unwrap();
    }
    rejects(drop(0, 0), Inv, F::SnapshotHandle);
    rejects(drop(7, 0xD20F), Inv, F::VmId);
    let ok = drop(0, 0xD20F).encode();
    for (at, v, status, field) in [
        (24, 1u8, Inv, F::Incarnation),
        (14, 1, Rsv, F::Flags),
        (40, 1, Rsv, F::Reserved),
        (127, 1, Rsv, F::Reserved),
        (200, 1, Rsv, F::Reserved),
    ] {
        let mut m = ok;
        m[at] = v;
        let rej = parse(&m).expect_err("must be refused");
        assert_eq!((rej.status, rej.detail), (status, field.wire()), "byte {at}");
    }
    // an older client never sends it; its other commands are the very same bytes
    for req in samples().into_iter().filter(|r| r.cmd.opcode() != Opcode::SnapshotDrop) {
        for minor in [0, 4] {
            let old = Request { hdr: Header { ver_minor: minor, ..req.hdr }, cmd: req.cmd };
            assert_eq!(parse(&old.encode()).unwrap(), old);
        }
    }
}

#[test]
fn version_1_6_wall_clock_in_the_reserve_of_create() {
    // the client's real time in CREATE (docs/GUEST_TIME.md): one field in the former reserve, one feature bit
    assert_eq!((VERSION_MAJOR, VERSION_MINOR), (1, 6));
    assert_eq!((FEATURE_WALL_CLOCK, FEATURES_KNOWN), (512, 0x3FF));
    assert_eq!(Field::WallClock.wire(), 32);
    assert_eq!(Field::ALL.len(), 33);
    assert_eq!(Opcode::ALL.len(), 19, "no new command");
    assert_eq!(Status::ALL.len(), 21, "no new status");
    assert_eq!(EventKind::ALL.len(), 12, "no new event");
    // at 120, little-endian; any value is taken (0 = unknown)
    for t in [0, 1, 1_762_870_000_123_456_789, u64::MAX] {
        let c = Create { wall_clock_ns: t, ..sample_create() };
        let req = Request { hdr: hdr(1, 9), cmd: Command::Create(c) };
        let raw = req.encode();
        assert_eq!(u64_at(&raw, 120), t);
        assert!(raw[128..].iter().all(|&x| x == 0));
        assert_eq!(parse(&raw), Ok(req));
    }
    // a 1.5 client's CREATE (zero at 120..128) is the very same bytes and means "unknown"
    let c = Create { wall_clock_ns: 0, ..sample_create() };
    for minor in [0, 3, 5] {
        let old = Request { hdr: Header { ver_minor: minor, seq: 5, vm_id: 9, incarnation: 0 }, cmd: Command::Create(c) };
        let raw = old.encode();
        assert!(raw[120..].iter().all(|&x| x == 0));
        assert_eq!(parse(&raw), Ok(old));
    }
    // a 1.6 client at a 1.5 manager: the time lands in its reserve and is refused, never silently
    // ignored (the client sends it only where HELLO announces bit 9)
    let raw = Request { hdr: hdr(1, 9), cmd: Command::Create(sample_create()) }.encode();
    assert!(raw[120..128].iter().any(|&x| x != 0));
}

/// A client takes the answer of a newer manager: any minor version decodes (minor versions only
/// add things), and the client does not keep its number — `encode` writes its own VERSION_MINOR.
/// So "decode, then encode" gives the bytes back except 6..8 (docs/FFI_SEAMS_1110.md, X1).
#[test]
fn decode_accepts_any_minor_version() {
    for rsp in sample_responses() {
        let mut raw = rsp.encode();
        raw[6..8].copy_from_slice(&(VERSION_MINOR + 7).to_le_bytes());
        assert_eq!(Response::decode(&raw), Ok(rsp));
        let back = rsp.encode();
        assert_eq!(&back[..6], &raw[..6]);
        assert_eq!(&back[8..], &raw[8..]);
        assert_eq!(u16::from_le_bytes([back[6], back[7]]), VERSION_MINOR);
    }
}
