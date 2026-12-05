// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Kani proofs of uno-ctl 1.6 `CREATE.wall_clock_ns` (docs/UNO_CTL.md §5.2, docs/GUEST_TIME.md):
//! bytes 120..128 of `CREATE`, the client's real time in Unix nanoseconds, 0 = unknown, any value valid.
//!
//! Needs the 1.6 `Create` (branch `rtc`): compiled only with `cargo kani --features kani-v16`, so a
//! tree without the field (1.5) still builds every other harness. Drop the feature gate once rtc is in
//! main.
use crate::*;

/// A CREATE every 1.6 parser accepts, apart from its time: 2 of 4 vCPUs, 1 of 2 GiB, 100 ms of CPU
/// per vCPU per 100 ms, two rings, a unicast MAC and IPv4 (the shape of the unit tests' sample).
fn create_at(wall_clock_ns: u64) -> Create {
    Create {
        tenant: 7,
        mem_max_bytes: 512 * CHUNK_BYTES,
        mem_possible_bytes: 1024 * CHUNK_BYTES,
        budget: Budget { quota_us: 200_000, period_us: 100_000 },
        vcpu_online: 2,
        vcpu_possible: 4,
        boot_mode: BootMode::Boot,
        disk_ring: 1,
        net_ring: 2,
        disk2_ring: RING_NONE,
        boot_arg: 0x42,
        guest_mac: [0x02, 0, 0, 0, 0, 1],
        guest_ip4: [10, 0, 0, 2],
        pci_dev: 0,
        console_ring: 0,
        cpu_profile: 0,
        wall_clock_ns,
    }
}

fn u64_at(raw: &[u8; REQ_SIZE], at: usize) -> u64 {
    u64::from_le_bytes([
        raw[at],
        raw[at + 1],
        raw[at + 2],
        raw[at + 3],
        raw[at + 4],
        raw[at + 5],
        raw[at + 6],
        raw[at + 7],
    ])
}

/// The layout and the round trip, for EVERY time `t` (and any `seq`; the rest of the CREATE fixed
/// and valid): `encode` puts `t` little-endian at 120..128 and changes no other byte against the
/// same CREATE with time 0; the time-0 CREATE has zeros at 120..128, i.e. is the very image a 1.5
/// client sends; `parse` accepts the image for every `t`, 0 included, and gives back exactly the
/// request, `wall_clock_ns` == `t` (encode -> parse is the identity; no range check refuses a time).
#[kani::proof]
#[kani::unwind(260)]
fn create_wall_clock_layout() {
    let t: u64 = kani::any();
    let hdr = Header { ver_minor: VERSION_MINOR, seq: kani::any(), vm_id: 9, incarnation: 0 };
    let req = Request { hdr, cmd: Command::Create(create_at(t)) };
    let raw = req.encode();
    let zero = Request { hdr, cmd: Command::Create(create_at(0)) }.encode();
    assert!(u64_at(&raw, 120) == t, "the time at 120, little-endian");
    assert!(raw[..120] == zero[..120] && raw[128..] == zero[128..], "the time moves no other byte");
    assert!(u64_at(&zero, 120) == 0, "0 = unknown is the former reserve: zeros");
    assert!(parse(&raw) == Ok(req), "any time accepted and read back exactly");
}

/// The time never decides a CREATE: for EVERY 256-byte image with the magic, major version 1 and
/// opcode CREATE (the other 248 bytes unconstrained, the time at 120..128 among them), `parse` of the
/// image and `parse` of the same image with 120..128 zeroed (what a 1.5 client sends) both accept or
/// both refuse; refusals are identical (status, detail, seq, opcode); accepted requests are equal but
/// for `wall_clock_ns`, which is the bytes 120..128 read little-endian in the first and 0 (unknown) in
/// the second. So there is no range check on the time, 0 is accepted, and every other rule of CREATE
/// holds exactly as before 1.6.
///
/// Not a harness any more (12.11, Kani on the Intel host): the two parses of a free image did not fit
/// 9.5 GB of CBMC (killed at the limit after 10 min of symex, 5.5 M steps; 4.0 M with
/// `--max-field-sensitivity-array-size 256`, killed as well). Proved as the two harnesses below,
/// which together give exactly this statement, nothing weakened:
/// * `create_parse_is_model`: for EVERY such image, `parse(raw) == create_model(raw)` — the whole
///   result, the refusal (status, detail, seq, opcode) or the request, field by field;
/// * `create_model_wall_clock_any_value`: the body of this function with `create_model` for `parse`.
/// The zeroed image is again such an image, so the first harness covers both calls; substituting it
/// into the second gives the body below for `parse`. One parse per harness instead of two.
pub fn wall_clock_any_value(parse: impl Fn(&[u8; REQ_SIZE]) -> Result<Request, Reject>, raw: [u8; REQ_SIZE]) {
    let t = u64_at(&raw, 120);
    let mut zeroed = raw;
    zeroed[120..128].copy_from_slice(&[0u8; 8]);
    match (parse(&raw), parse(&zeroed)) {
        (Ok(a), Ok(b)) => {
            let (Command::Create(ca), Command::Create(cb)) = (a.cmd, b.cmd) else {
                panic!("CREATE parsed as another command")
            };
            assert!(ca.wall_clock_ns == t, "the time is read as sent");
            assert!(cb.wall_clock_ns == 0, "zeros are 0 = unknown");
            assert!(a.hdr == b.hdr, "the header does not depend on the time");
            assert!(Create { wall_clock_ns: 0, ..ca } == cb, "no other field depends on the time");
        }
        (Err(ea), Err(eb)) => assert!(ea == eb, "refused the same way with any time"),
        _ => panic!("the time decided whether CREATE is accepted"),
    }
}

fn u16_at(raw: &[u8; REQ_SIZE], at: usize) -> u16 {
    u16::from_le_bytes([raw[at], raw[at + 1]])
}

fn u32_at(raw: &[u8; REQ_SIZE], at: usize) -> u32 {
    u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]])
}

/// What `parse` must answer to a 256-byte image with the magic, major version 1 and opcode CREATE,
/// written as plain reads at fixed offsets (docs/UNO_CTL.md, the CREATE layout) and the rules of
/// `parse` / `parse_create` in their order. Uses the public helpers of `proto` (`mem_size_ok`,
/// `Budget::per_vcpu_us`, `BootMode::from_wire`), which take no time; the time (120..128) is only
/// copied into `wall_clock_ns`. Only for the images the harnesses give it (magic, version, opcode set).
fn create_model(raw: &[u8; REQ_SIZE]) -> Result<Request, Reject> {
    let (ver_minor, seq, opcode, flags) = (u16_at(raw, 6), u32_at(raw, 8), u16_at(raw, 12), u16_at(raw, 14));
    let (vm_id, incarnation) = (u64_at(raw, 16), u64_at(raw, 24));
    let bad = |status: Status, field: Field| Err(Reject { status, detail: field.wire(), seq, opcode });
    let invalid = |field: Field| bad(Status::InvalidArg, field);
    let zero = |from: usize, to: usize| raw[from..to].iter().all(|&b| b == 0);
    if flags != 0 {
        return bad(Status::ReservedNonZero, Field::Flags);
    }
    if vm_id == 0 {
        return invalid(Field::VmId);
    }
    if incarnation != 0 {
        return invalid(Field::Incarnation);
    }
    if !zero(69, 72) || !zero(102, 104) {
        return bad(Status::ReservedNonZero, Field::Reserved);
    }
    let c = Create {
        tenant: u64_at(raw, 32),
        mem_max_bytes: u64_at(raw, 40),
        mem_possible_bytes: u64_at(raw, 48),
        budget: Budget { quota_us: u32_at(raw, 56), period_us: u32_at(raw, 60) },
        vcpu_online: u16_at(raw, 64),
        vcpu_possible: u16_at(raw, 66),
        boot_mode: BootMode::Boot, // set below from byte 68
        disk_ring: u32_at(raw, 72),
        net_ring: u32_at(raw, 76),
        disk2_ring: u32_at(raw, 80),
        pci_dev: u32_at(raw, 84),
        boot_arg: u64_at(raw, 88),
        guest_mac: [raw[96], raw[97], raw[98], raw[99], raw[100], raw[101]],
        guest_ip4: [raw[104], raw[105], raw[106], raw[107]],
        console_ring: u32_at(raw, 108),
        cpu_profile: u64_at(raw, 112),
        wall_clock_ns: u64_at(raw, 120),
    };
    if c.tenant == 0 {
        return invalid(Field::Tenant);
    }
    if !mem_size_ok(c.mem_max_bytes) {
        return invalid(Field::MemMax);
    }
    if !mem_size_ok(c.mem_possible_bytes) || c.mem_possible_bytes < c.mem_max_bytes {
        return invalid(Field::MemPossible);
    }
    if c.vcpu_possible == 0 || c.vcpu_possible > MAX_VCPUS {
        return invalid(Field::VcpuPossible);
    }
    if c.vcpu_online == 0 || c.vcpu_online > c.vcpu_possible {
        return invalid(Field::VcpuOnline);
    }
    if c.budget.period_us < PERIOD_MIN_US || c.budget.period_us > PERIOD_MAX_US {
        return invalid(Field::CpuPeriod);
    }
    if c.budget.per_vcpu_us(c.vcpu_online).is_none() {
        return invalid(Field::CpuQuota);
    }
    let Some(boot_mode) = BootMode::from_wire(raw[68]) else {
        return invalid(Field::BootMode);
    };
    if matches!(boot_mode, BootMode::Snapshot) && c.boot_arg != 0 {
        return invalid(Field::BootArg);
    }
    if c.disk_ring == RING_NONE {
        return invalid(Field::DiskRing);
    }
    if c.net_ring != RING_NONE && c.net_ring == c.disk_ring {
        return invalid(Field::NetRing);
    }
    if c.disk2_ring != RING_NONE && (c.disk2_ring == c.disk_ring || c.disk2_ring == c.net_ring) {
        return invalid(Field::Disk2Ring);
    }
    if c.pci_dev != 0 && (c.pci_dev & PCI_DEV_PRESENT == 0 || c.pci_dev & 0x7FFF_0000 != 0) {
        return invalid(Field::PciDev);
    }
    let window = c.console_ring & !CONSOLE_RING_PRESENT;
    if c.console_ring != 0
        && (c.console_ring & CONSOLE_RING_PRESENT == 0
            || window == c.disk_ring
            || window == c.net_ring
            || window == c.disk2_ring)
    {
        return invalid(Field::ConsoleRing);
    }
    if !zero(128, REQ_SIZE) {
        return bad(Status::ReservedNonZero, Field::Reserved);
    }
    let hdr = Header { ver_minor, seq, vm_id, incarnation };
    Ok(Request { hdr, cmd: Command::Create(Create { boot_mode, ..c }) })
}

/// A free CREATE image: magic, major version 1 and opcode CREATE set, the other 248 bytes any.
fn any_create_image() -> [u8; REQ_SIZE] {
    let mut raw: [u8; REQ_SIZE] = kani::any();
    raw[0..4].copy_from_slice(&REQ_MAGIC.to_le_bytes());
    raw[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
    raw[12..14].copy_from_slice(&Opcode::Create.wire().to_le_bytes());
    raw
}

/// First half of `wall_clock_any_value`: for EVERY CREATE image, `parse` gives exactly what
/// `create_model` gives — the same refusal (status, detail, seq, opcode) or the same request.
#[kani::proof]
#[kani::unwind(260)]
fn create_parse_is_model() {
    let raw = any_create_image();
    assert!(parse(&raw) == create_model(&raw), "parse is the CREATE model");
}

/// Second half: `wall_clock_any_value` for `create_model`, on EVERY CREATE image.
#[kani::proof]
#[kani::unwind(260)]
fn create_model_wall_clock_any_value() {
    wall_clock_any_value(create_model, any_create_image());
}
