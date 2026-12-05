// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Test support (feature `testkit`, off by default): a tiny deterministic PRNG and generators of
//! valid and of damaged requests. Shared by the tests of this crate and of `vm-model`, so that the
//! fuzz tests run on stable Rust with a fixed seed and without external crates.
#![allow(clippy::indexing_slicing)]

use crate::proto::*;

/// SplitMix64. Deterministic, seedable, good enough to drive tests.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// A generator with this seed.
    pub const fn new(seed: u64) -> Self {
        Rng(seed)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `0..n` (`0` if `n` is 0).
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    /// `true` with probability `num / den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    /// One element of a non-empty slice.
    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }

    /// Fill a buffer with random bytes.
    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// The value ranges the generators draw from. Small ranges make random commands collide on the
/// same VMs and rings, which is where the interesting states are.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    /// VM ids are drawn from `1..=ids`.
    pub ids: u64,
    /// Ring windows are drawn from `0..rings` (at least 3).
    pub rings: u32,
    /// `mem_possible` is at most this many chunks (at least 1).
    pub mem_chunks: u32,
    /// `vcpu_possible` is at most this (1..=64).
    pub vcpus: u16,
    /// Tenants are drawn from `1..=tenants`.
    pub tenants: u64,
}

impl Shape {
    /// A small world: a handful of VMs fighting for a handful of rings.
    pub const SMALL: Shape = Shape { ids: 12, rings: 16, mem_chunks: 24, vcpus: 4, tenants: 3 };
}

fn vm_id(rng: &mut Rng, shape: &Shape) -> u64 {
    1 + rng.below(shape.ids.max(1))
}

/// A `CREATE` payload that passes the parser.
pub fn valid_create(rng: &mut Rng, shape: &Shape) -> Create {
    let vcpu_possible = 1 + rng.below(u64::from(shape.vcpus.clamp(1, MAX_VCPUS))) as u16;
    let vcpu_online = 1 + rng.below(u64::from(vcpu_possible)) as u16;
    let period_us = rng.pick(&[PERIOD_MIN_US, 10_000, 100_000, PERIOD_MAX_US]);
    let each = BUDGET_MIN_US + rng.below(u64::from(period_us - BUDGET_MIN_US) + 1) as u32;
    let quota_us = each * u32::from(vcpu_online) + rng.below(u64::from(vcpu_online)) as u32;
    let possible_chunks = 1 + rng.below(u64::from(shape.mem_chunks.max(1)));
    let max_chunks = 1 + rng.below(possible_chunks);
    let rings = shape.rings.max(3);
    let disk_ring = rng.below(u64::from(rings)) as u32;
    let net_ring = if rng.chance(1, 5) {
        RING_NONE
    } else {
        (disk_ring + 1 + rng.below(u64::from(rings) - 1) as u32) % rings
    };
    let mut disk2_ring = RING_NONE;
    if rng.chance(1, 4) {
        let candidate = rng.below(u64::from(rings)) as u32;
        if candidate != disk_ring && candidate != net_ring {
            disk2_ring = candidate;
        }
    }
    let boot_mode = if rng.chance(1, 2) { BootMode::Boot } else { BootMode::Snapshot };
    let boot_arg = if matches!(boot_mode, BootMode::Boot) { rng.next_u64() } else { 0 };
    let mut guest_mac = [0u8; 6];
    rng.fill(&mut guest_mac);
    let mut guest_ip4 = [0u8; 4];
    rng.fill(&mut guest_ip4);
    // 1.3: now and then a console ring and a CPU profile; zero addresses (a golden-snapshot wake)
    let mut console_ring = 0;
    if rng.chance(1, 4) {
        let candidate = rng.below(u64::from(rings)) as u32;
        if candidate != disk_ring && candidate != net_ring && candidate != disk2_ring {
            console_ring = CONSOLE_RING_PRESENT | candidate;
        }
    }
    let cpu_profile = if rng.chance(1, 4) { 1 + rng.below(3) } else { 0 };
    if rng.chance(1, 6) {
        guest_mac = [0; 6];
        guest_ip4 = [0; 4];
    }
    Create {
        tenant: 1 + rng.below(shape.tenants.max(1)),
        mem_max_bytes: max_chunks * CHUNK_BYTES,
        mem_possible_bytes: possible_chunks * CHUNK_BYTES,
        budget: Budget { quota_us, period_us },
        vcpu_online,
        vcpu_possible,
        boot_mode,
        disk_ring,
        net_ring,
        disk2_ring,
        boot_arg,
        guest_mac,
        guest_ip4,
        pci_dev: 0,
        console_ring,
        cpu_profile,
        wall_clock_ns: if rng.chance(1, 2) { rng.below(u64::MAX) } else { 0 },
    }
}

/// A `SET_GUEST_ADDR` that passes the parser: unicast addresses, sometimes zero.
pub fn valid_guest_addr(rng: &mut Rng) -> Command {
    let mut guest_mac = [0u8; 6];
    let mut guest_ip4 = [0u8; 4];
    if rng.chance(5, 6) {
        rng.fill(&mut guest_mac);
        guest_mac[0] &= 0xFE;
    }
    if rng.chance(5, 6) {
        guest_ip4 = [10, rng.below(256) as u8, rng.below(256) as u8, 1 + rng.below(254) as u8];
    }
    Command::SetGuestAddr { guest_mac, guest_ip4 }
}

/// A request that passes the parser, with this `seq`. Lifecycle commands dominate.
pub fn valid_request(rng: &mut Rng, shape: &Shape, seq: u32) -> Request {
    let mut hdr = Header { ver_minor: VERSION_MINOR, seq, vm_id: vm_id(rng, shape), incarnation: 0 };
    let cmd = match rng.below(32) {
        0..=7 => Command::Create(valid_create(rng, shape)),
        8..=11 => Command::Destroy,
        12..=13 => Command::Pause,
        14..=17 => Command::Resume,
        18..=19 => {
            let incremental = rng.chance(1, 4);
            let snapshot_handle = 1 + rng.below(1 << 20);
            Command::Snapshot(Snapshot {
                resume_after: rng.chance(1, 2),
                incremental,
                snapshot_handle,
                parent_handle: if incremental { snapshot_handle + 1 } else { 0 },
            })
        }
        20..=22 => {
            let (lazy, snapshot_handle) = (rng.chance(2, 3), 1 + rng.below(1 << 20));
            if rng.chance(2, 3) {
                Command::Restore(Restore::plain(lazy, snapshot_handle))
            } else {
                // 1.4: a clone with a new identity — a MAC with its bit, or without a MAC at all
                let guest_mac =
                    if rng.chance(2, 3) { [2, 0, 10, 30, rng.below(256) as u8, rng.below(256) as u8] } else { [0; 6] };
                let mut identity_mask = (rng.below(8) as u32) << 1;
                if guest_mac != [0; 6] {
                    identity_mask |= IDENTITY_MAC;
                } else if identity_mask == 0 {
                    identity_mask = IDENTITY_MACHINE_ID;
                }
                Command::Restore(Restore { lazy, snapshot_handle, guest_mac, identity_mask })
            }
        }
        23 => {
            let period_us = rng.pick(&[PERIOD_MIN_US, 10_000, 100_000, PERIOD_MAX_US]);
            let quota_us = BUDGET_MIN_US + rng.below(u64::from(period_us) * 4) as u32;
            Command::SetBudget(Budget { quota_us, period_us })
        }
        24 => Command::BalloonTarget {
            target_bytes: (1 + rng.below(u64::from(shape.mem_chunks.max(1)))) * CHUNK_BYTES,
        },
        25..=26 => Command::Stats,
        27 => {
            hdr.vm_id = 0;
            if rng.chance(1, 2) {
                Command::Stats
            } else {
                Command::Hello
            }
        }
        28 => {
            hdr.vm_id = 0;
            Command::List { cursor: rng.below(40) as u32 * rng.below(8) as u32 }
        }
        29..=30 => {
            hdr.vm_id = 0;
            Command::Event
        }
        _ => match rng.below(7) {
            // 1.5: node-wide, names a snapshot handle
            6 => {
                hdr.vm_id = 0;
                Command::SnapshotDrop { snapshot_handle: 1 + rng.below(1 << 20) }
            }
            // 1.3
            4 => Command::Power {
                action: rng.pick(PowerAction::ALL),
                grace_ms: rng.pick(&[0, 1, 50, 5_000, POWER_GRACE_MAX_MS]),
            },
            5 => valid_guest_addr(rng),
            0 => {
                let c = valid_create(rng, shape);
                Command::Fork(Fork {
                    child_paused: rng.chance(1, 2),
                    child_id: hdr.vm_id + 1,
                    disk_ring: c.disk_ring,
                    net_ring: c.net_ring,
                    disk2_ring: c.disk2_ring,
                    guest_mac: c.guest_mac,
                    guest_ip4: c.guest_ip4,
                })
            }
            // 1.1: mostly within the shape (so that they act), now and then anywhere up to the limit
            1 => Command::SetVcpus {
                vcpu_online: if rng.chance(3, 4) {
                    1 + rng.below(u64::from(shape.vcpus.max(1))) as u16
                } else {
                    1 + rng.below(u64::from(MAX_VCPUS)) as u16
                },
            },
            2 => Command::SetMemMax {
                mem_max_bytes: (1 + rng.below(u64::from(shape.mem_chunks.max(1)))) * CHUNK_BYTES,
            },
            _ => {
                let op = rng.pick(DirtyOp::ALL);
                let handle = if matches!(op, DirtyOp::FetchAndClear) { 1 + rng.below(1 << 20) } else { 0 };
                Command::DirtyLog(DirtyLog { op, handle })
            }
        },
    };
    Request { hdr, cmd }
}

/// Damage an encoded request in place: overwrite bytes, flip bits, or replace whole fields with
/// boundary values. `seq` (bytes 8..12) is left alone so the caller keeps control of it.
pub fn mutate(rng: &mut Rng, raw: &mut [u8; REQ_SIZE]) {
    const EDGES: [u64; 10] =
        [0, 1, 2, 0x7f, 0xff, 0xffff, 0xffff_ffff, u64::MAX, CHUNK_BYTES - 1, MEM_LIMIT_BYTES + CHUNK_BYTES];
    let seq = [raw[8], raw[9], raw[10], raw[11]];
    for _ in 0..1 + rng.below(3) {
        // Mostly inside the command area, where the fields are; sometimes anywhere, including the
        // reserved authentication area.
        let span = (if rng.chance(7, 8) { REQ_CMD_SIZE } else { REQ_SIZE }) as u64;
        match rng.below(5) {
            0 => {
                let at = rng.below(span) as usize;
                raw[at] = rng.next_u64() as u8;
            }
            1 => {
                let at = rng.below(span) as usize;
                raw[at] ^= 1 << rng.below(8);
            }
            2 => {
                // an 8-byte field
                let at = 8 * rng.below(span / 8) as usize;
                let v = if rng.chance(1, 2) { rng.pick(&EDGES) } else { rng.next_u64() };
                raw[at..at + 8].copy_from_slice(&v.to_le_bytes());
            }
            3 => {
                // a 4-byte field
                let at = 4 * rng.below(span / 4) as usize;
                let v = if rng.chance(1, 2) { rng.pick(&EDGES) as u32 } else { rng.next_u64() as u32 };
                raw[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            _ => {
                // a 2-byte field: opcodes, flags, vCPU counts
                let at = 2 * rng.below(span / 2) as usize;
                let v = if rng.chance(1, 2) {
                    rng.pick(Opcode::ALL).wire()
                } else {
                    rng.below(70) as u16
                };
                raw[at..at + 2].copy_from_slice(&v.to_le_bytes());
            }
        }
    }
    raw[8..12].copy_from_slice(&seq);
}

/// The context-free invariants every accepted request satisfies. `Err` names the broken one.
pub fn check_request(req: &Request) -> Result<(), &'static str> {
    let vm_cmd = !matches!(
        req.cmd,
        Command::Hello | Command::List { .. } | Command::Event | Command::Stats | Command::SnapshotDrop { .. }
    );
    if vm_cmd && req.hdr.vm_id == 0 {
        return Err("VM command without a VM id");
    }
    match &req.cmd {
        Command::Create(c) => {
            if c.vcpu_online == 0 || c.vcpu_online > c.vcpu_possible || c.vcpu_possible > MAX_VCPUS {
                return Err("vcpu_online <= vcpu_possible <= MAX_VCPUS");
            }
            if !mem_size_ok(c.mem_max_bytes)
                || !mem_size_ok(c.mem_possible_bytes)
                || c.mem_max_bytes > c.mem_possible_bytes
            {
                return Err("mem_max <= mem_possible, both multiples of 2 MiB");
            }
            match c.budget.per_vcpu_us(c.vcpu_online) {
                Some(each) if each >= BUDGET_MIN_US && each <= c.budget.period_us => {}
                _ => return Err("per-vCPU budget in range"),
            }
            if c.disk_ring == RING_NONE
                || (c.net_ring != RING_NONE && c.net_ring == c.disk_ring)
                || (c.disk2_ring != RING_NONE && (c.disk2_ring == c.disk_ring || c.disk2_ring == c.net_ring))
            {
                return Err("ring windows distinct");
            }
            if c.tenant == 0 || req.hdr.incarnation != 0 {
                return Err("tenant set, incarnation unset");
            }
            if let Some(w) = c.console_window() {
                if w == c.disk_ring || w == c.net_ring || w == c.disk2_ring {
                    return Err("console ring distinct");
                }
            } else if c.console_ring != 0 {
                return Err("console ring: 0 or PRESENT | window");
            }
        }
        Command::Power { grace_ms, .. } => {
            if *grace_ms > POWER_GRACE_MAX_MS {
                return Err("power grace");
            }
        }
        Command::SetGuestAddr { guest_mac, guest_ip4 } => {
            if !guest_mac_ok(guest_mac) || !guest_ip4_ok(guest_ip4) {
                return Err("guest addresses");
            }
        }
        Command::Snapshot(s) => {
            if s.snapshot_handle == 0 || s.incremental != (s.parent_handle != 0) {
                return Err("snapshot handles");
            }
        }
        Command::Restore(s) => {
            if s.snapshot_handle == 0 {
                return Err("restore handle");
            }
            let mac = s.guest_mac != [0; 6];
            if s.identity_mask & !IDENTITY_MASK_KNOWN != 0
                || (s.identity_mask & IDENTITY_MAC != 0) != mac
                || (mac && !guest_mac_ok(&s.guest_mac))
            {
                return Err("restore identity");
            }
        }
        Command::SetBudget(b) => {
            if !b.shape_ok() || b.quota_us < BUDGET_MIN_US {
                return Err("budget shape");
            }
        }
        Command::BalloonTarget { target_bytes } => {
            if !mem_size_ok(*target_bytes) {
                return Err("balloon target");
            }
        }
        Command::SetMemMax { mem_max_bytes } => {
            if !mem_size_ok(*mem_max_bytes) {
                return Err("mem_max");
            }
        }
        Command::SetVcpus { vcpu_online } => {
            if *vcpu_online == 0 || *vcpu_online > MAX_VCPUS {
                return Err("vcpu_online");
            }
        }
        Command::Fork(f) => {
            if f.child_id == 0 || f.child_id == req.hdr.vm_id || f.disk_ring == RING_NONE {
                return Err("fork child");
            }
        }
        Command::SnapshotDrop { snapshot_handle } => {
            if *snapshot_handle == 0 || req.hdr.vm_id != 0 || req.hdr.incarnation != 0 {
                return Err("snapshot drop: a handle, no VM");
            }
        }
        _ => {}
    }
    Ok(())
}
