// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The installer's partition table (docs/INSTALLER.md): GPT with a protective
//! MBR, five partitions — the ESP, the system slots A and B, `uno-state` (docs/AB_SLOTS.md §1) and data —
//! each from a 1 MiB boundary. Pure: sectors in, bytes out; the disk I/O is the installer's
//! (`selftest::t_install` for now). Host tests and proofs in manager/seams (the same file, `#[path]`).
//!
//! UEFI 2.10 §5.3: the primary header in LBA 1, its 128 entries of 128 bytes from LBA 2, the backup entries
//! just below the last LBA and the backup header in the last LBA; CRC-32 (zlib) over the header with its own
//! CRC field zero, and over the entry array. Sector 512 or 4096 bytes: the table takes 34 or 6 sectors.

/// Partition type GUIDs (mixed-endian on disk, as `guid_bytes` writes them).
pub const TYPE_ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
/// A system slot: a signed image (docs/IMAGE_SIGNING.md) as raw bytes. Ours.
pub const TYPE_SLOT: &str = "7a3b1b2c-5e4d-4f60-9a1e-6e766d650001";
/// docs/AB_SLOTS.md §1.
pub const TYPE_STATE: &str = "1bd03938-4bd2-4a47-a3a0-7c4e1564e01e";
/// The data partition (the service VM's disks and files). Ours.
pub const TYPE_DATA: &str = "7a3b1b2c-5e4d-4f60-9a1e-6e766d650002";

pub const ENTRIES: u64 = 128;
pub const ENTRY_SIZE: u64 = 128;
pub const HEADER_SIZE: u32 = 92;
const MIB: u64 = 1 << 20;
/// Sizes of the fixed partitions, bytes.
pub const ESP_SIZE: u64 = 256 * MIB;
pub const SLOT_SIZE: u64 = 512 * MIB;
pub const STATE_SIZE: u64 = 64 * 1024;
/// Partitions, in table order.
pub const N_PARTS: usize = 5;
pub const P_ESP: usize = 0;
pub const P_SLOT_A: usize = 1;
pub const P_SLOT_B: usize = 2;
pub const P_STATE: usize = 3;
pub const P_DATA: usize = 4;
const NAMES: [&str; N_PARTS] = ["EFI system partition", "uno-slot-a", "uno-slot-b", "uno-state", "uno-data"];
const TYPES: [&str; N_PARTS] = [TYPE_ESP, TYPE_SLOT, TYPE_SLOT, TYPE_STATE, TYPE_DATA];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub type_guid: [u8; 16],
    pub guid: [u8; 16],
    /// First and last LBA, inclusive.
    pub first: u64,
    pub last: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    pub sector: u64,
    pub sectors: u64,
    pub disk_guid: [u8; 16],
    pub parts: [Part; N_PARTS],
}

/// CRC-32 as zlib computes it (reflected, polynomial 0xEDB88320, pre- and post-inverted).
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// A GUID's text ("8-4-4-4-12", lower or upper case) as its 16 bytes on disk: the first three groups
/// little endian, the rest as written. `None` for anything else.
pub fn guid_bytes(text: &str) -> Option<[u8; 16]> {
    let t = text.as_bytes();
    if t.len() != 36 || [8, 13, 18, 23].iter().any(|&i| t[i] != b'-') {
        return None;
    }
    let hex = |i: usize| -> Option<u8> {
        let v = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        Some(v(t[i])? << 4 | v(t[i + 1])?)
    };
    let mut out = [0u8; 16];
    // group 1 (bytes 0..8 of the text) little endian
    for k in 0..4 {
        out[k] = hex(6 - 2 * k)?;
    }
    for k in 0..2 {
        out[4 + k] = hex(11 - 2 * k)?;
        out[6 + k] = hex(16 - 2 * k)?;
    }
    for k in 0..2 {
        out[8 + k] = hex(19 + 2 * k)?;
    }
    for k in 0..6 {
        out[10 + k] = hex(24 + 2 * k)?;
    }
    Some(out)
}

/// A GUID of our own for this disk and partition: FNV-1a over the disk's serial and `index`, with the
/// version (4) and variant bits set so it is a well-formed random-style GUID. Deterministic: the same
/// disk installed again gets the same GUIDs.
pub fn derived_guid(serial: &[u8], index: u32) -> [u8; 16] {
    let mut h = [0xcbf2_9ce4_8422_2325u64, 0x84222325_cbf29ce4u64 ^ 0x0100_0000_01b3];
    for (j, hh) in h.iter_mut().enumerate() {
        for &b in serial.iter().chain(&index.to_le_bytes()).chain(&[j as u8]) {
            *hh = (*hh ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    let mut g = [0u8; 16];
    g[..8].copy_from_slice(&h[0].to_le_bytes());
    g[8..].copy_from_slice(&h[1].to_le_bytes());
    g[7] = (g[7] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

/// Sectors the entry array takes.
pub fn entry_sectors(sector: u64) -> u64 {
    (ENTRIES * ENTRY_SIZE).div_ceil(sector)
}

/// Sectors the table takes at the head of the disk (MBR, header, entries) and at its tail (entries, header).
pub fn head_sectors(sector: u64) -> u64 {
    2 + entry_sectors(sector)
}
pub fn tail_sectors(sector: u64) -> u64 {
    1 + entry_sectors(sector)
}

/// The layout for a disk of `sectors` sectors of `sector` bytes (512 or 4096), identified by `serial`:
/// ESP, A, B, uno-state, data, each from a 1 MiB boundary, data to the last usable sector. `None` when the
/// disk is too small for them (data gets 1 MiB at least) or the sector size is not one we write.
pub fn layout(sector: u64, sectors: u64, serial: &[u8]) -> Option<Table> {
    if sector != 512 && sector != 4096 {
        return None;
    }
    let per_mib = MIB / sector;
    let first_usable = head_sectors(sector);
    let last_usable = sectors.checked_sub(1 + tail_sectors(sector))?;
    let mut next = first_usable.div_ceil(per_mib) * per_mib;
    let mut parts = [Part { type_guid: [0; 16], guid: [0; 16], first: 0, last: 0 }; N_PARTS];
    let sizes = [ESP_SIZE, SLOT_SIZE, SLOT_SIZE, STATE_SIZE, 0];
    for (i, p) in parts.iter_mut().enumerate() {
        p.type_guid = guid_bytes(TYPES[i])?;
        p.guid = derived_guid(serial, i as u32 + 1);
        p.first = next;
        if sizes[i] == 0 {
            p.last = last_usable;
            if p.last < p.first + per_mib - 1 {
                return None;
            }
        } else {
            p.last = next + sizes[i] / sector - 1;
            next = (p.last + 1).div_ceil(per_mib) * per_mib;
            if p.last > last_usable {
                return None;
            }
        }
    }
    Some(Table { sector, sectors, disk_guid: derived_guid(serial, 0), parts })
}

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}

/// The entry array (ENTRIES x ENTRY_SIZE bytes) into `out`.
fn entries(t: &Table, out: &mut [u8]) {
    out[..(ENTRIES * ENTRY_SIZE) as usize].fill(0);
    for (i, p) in t.parts.iter().enumerate() {
        let e = i * ENTRY_SIZE as usize;
        put(out, e, &p.type_guid);
        put(out, e + 16, &p.guid);
        put(out, e + 32, &p.first.to_le_bytes());
        put(out, e + 40, &p.last.to_le_bytes());
        // attributes 0; the name, UTF-16LE, NUL padded (ASCII names only)
        for (k, c) in NAMES[i].bytes().enumerate().take(36) {
            put(out, e + 56 + 2 * k, &[c, 0]);
        }
    }
}

/// One header (92 bytes) into `out[..sector]` (the rest of the sector zero).
fn header(t: &Table, my_lba: u64, alt_lba: u64, entries_lba: u64, entries_crc: u32, out: &mut [u8]) {
    let s = t.sector as usize;
    out[..s].fill(0);
    put(out, 0, b"EFI PART");
    put(out, 8, &0x0001_0000u32.to_le_bytes());
    put(out, 12, &HEADER_SIZE.to_le_bytes());
    put(out, 24, &my_lba.to_le_bytes());
    put(out, 32, &alt_lba.to_le_bytes());
    put(out, 40, &head_sectors(t.sector).to_le_bytes());
    put(out, 48, &(t.sectors - 1 - tail_sectors(t.sector)).to_le_bytes());
    put(out, 56, &t.disk_guid);
    put(out, 72, &entries_lba.to_le_bytes());
    put(out, 80, &(ENTRIES as u32).to_le_bytes());
    put(out, 84, &(ENTRY_SIZE as u32).to_le_bytes());
    put(out, 88, &entries_crc.to_le_bytes());
    let crc = crc32(&out[..HEADER_SIZE as usize]);
    put(out, 16, &crc.to_le_bytes());
}

/// The head of the disk: protective MBR (LBA 0), primary header (LBA 1), entries (LBA 2..). `out` holds
/// `head_sectors(sector) * sector` bytes at least; returns how many were written.
pub fn head(t: &Table, out: &mut [u8]) -> usize {
    let s = t.sector as usize;
    let n = head_sectors(t.sector) as usize * s;
    out[..n].fill(0);
    // the protective MBR: one partition of type 0xEE from LBA 1 over the whole disk (or what fits in 32 bits)
    let size = (t.sectors - 1).min(0xFFFF_FFFF) as u32;
    put(out, 446, &[0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF]);
    put(out, 454, &1u32.to_le_bytes());
    put(out, 458, &size.to_le_bytes());
    put(out, 510, &[0x55, 0xAA]);
    entries(t, &mut out[2 * s..]);
    let ecrc = crc32(&out[2 * s..2 * s + (ENTRIES * ENTRY_SIZE) as usize]);
    let mut h = [0u8; 4096];
    header(t, 1, t.sectors - 1, 2, ecrc, &mut h);
    put(out, s, &h[..s]);
    n
}

/// The tail of the disk: backup entries, then the backup header in the last sector. `out` holds
/// `tail_sectors(sector) * sector` bytes at least; returns how many were written. Written at LBA
/// `sectors - tail_sectors(sector)`.
pub fn tail(t: &Table, out: &mut [u8]) -> usize {
    let s = t.sector as usize;
    let n = tail_sectors(t.sector) as usize * s;
    out[..n].fill(0);
    entries(t, out);
    let ecrc = crc32(&out[..(ENTRIES * ENTRY_SIZE) as usize]);
    let mut h = [0u8; 4096];
    header(t, t.sectors - 1, 1, t.sectors - tail_sectors(t.sector), ecrc, &mut h);
    put(out, n - s, &h[..s]);
    n
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// What a disk's head says: the primary header at LBA 1 and its entries, checked (signature, size, CRCs,
/// its own LBA, the entry geometry), as a `Table` of our five partitions in order — `None` when it is not
/// ours: `head` is `head_sectors(sector) * sector` bytes from LBA 0, `sectors` the disk's size.
pub fn parse_head(sector: u64, sectors: u64, head: &[u8]) -> Option<Table> {
    let s = sector as usize;
    if (sector != 512 && sector != 4096) || head.len() < head_sectors(sector) as usize * s {
        return None;
    }
    let h = &head[s..2 * s];
    if &h[..8] != b"EFI PART" || u32_at(h, 12) != HEADER_SIZE || u64_at(h, 24) != 1 {
        return None;
    }
    let mut hc = [0u8; HEADER_SIZE as usize];
    hc.copy_from_slice(&h[..HEADER_SIZE as usize]);
    hc[16..20].fill(0);
    if crc32(&hc) != u32_at(h, 16) || u64_at(h, 32) != sectors - 1 || u64_at(h, 72) != 2 {
        return None;
    }
    if u32_at(h, 80) != ENTRIES as u32 || u32_at(h, 84) != ENTRY_SIZE as u32 {
        return None;
    }
    let e = &head[2 * s..2 * s + (ENTRIES * ENTRY_SIZE) as usize];
    if crc32(e) != u32_at(h, 88) {
        return None;
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&h[56..72]);
    let mut parts = [Part { type_guid: [0; 16], guid: [0; 16], first: 0, last: 0 }; N_PARTS];
    for (i, p) in parts.iter_mut().enumerate() {
        let x = &e[i * ENTRY_SIZE as usize..(i + 1) * ENTRY_SIZE as usize];
        p.type_guid.copy_from_slice(&x[..16]);
        p.guid.copy_from_slice(&x[16..32]);
        p.first = u64_at(x, 32);
        p.last = u64_at(x, 40);
        if p.type_guid != guid_bytes(TYPES[i])? || p.first > p.last || p.last >= sectors {
            return None;
        }
    }
    // the rest of the entries must be unused
    if e[N_PARTS * ENTRY_SIZE as usize..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(Table { sector, sectors, disk_guid, parts })
}

/// Byte offset and length of partition `i` of `t`.
pub fn part_bytes(t: &Table, i: usize) -> (u64, u64) {
    let p = &t.parts[i];
    (p.first * t.sector, (p.last - p.first + 1) * t.sector)
}
