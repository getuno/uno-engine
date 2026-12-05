// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The multiboot2 information structure seL4's x86 boot reads (`src/arch/x86/kernel/boot_sys.c`,
//! `try_boot_sys_mbi2`): command line (1), modules (3), memory map (6), framebuffer (8), ACPI RSDP
//! (14 or 15), end (0). Tags are 8-byte aligned; the kernel walks them by `ROUND_UP(size, 3)`.
//! Written into a buffer the caller owns (below 4 GiB: the kernel reads it in 32-bit mode).

/// In EAX at the kernel's entry (handoff.rs puts it there).
#[allow(dead_code)]
pub const MAGIC: u32 = 0x36d7_6289;

pub const TAG_END: u32 = 0;
pub const TAG_CMDLINE: u32 = 1;
pub const TAG_MODULE: u32 = 3;
pub const TAG_MEMORY: u32 = 6;
pub const TAG_FB: u32 = 8;
pub const TAG_ACPI_1: u32 = 14;
pub const TAG_ACPI_2: u32 = 15;

/// Memory map entry types (multiboot2 = E820).
pub const MEM_USABLE: u32 = 1;
pub const MEM_RESERVED: u32 = 2;
pub const MEM_ACPI_RECLAIM: u32 = 3;
pub const MEM_ACPI_NVS: u32 = 4;
pub const MEM_BAD: u32 = 5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmapEntry {
    pub addr: u64,
    pub len: u64,
    pub ty: u32,
}

pub struct Builder<'a> {
    buf: &'a mut [u8],
    len: usize,
}

#[derive(Debug)]
pub struct Full;

fn put_u32(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], v: u64) {
    b[..8].copy_from_slice(&v.to_le_bytes());
}

impl<'a> Builder<'a> {
    /// `buf` must be 8-byte aligned (page aligned in practice).
    pub fn new(buf: &'a mut [u8]) -> Builder<'a> {
        debug_assert!(buf.as_ptr() as usize % 8 == 0 && buf.len() >= 16);
        buf[..8].fill(0); // total_size, reserved: filled by finish()
        Builder { buf, len: 8 }
    }

    /// Starts a tag; returns its payload (zeroed) to fill in.
    fn tag(&mut self, ty: u32, payload: usize) -> Result<&mut [u8], Full> {
        let at = (self.len + 7) & !7;
        let size = 8 + payload;
        if at + size > self.buf.len() {
            return Err(Full);
        }
        self.buf[self.len..at].fill(0);
        put_u32(&mut self.buf[at..], ty);
        put_u32(&mut self.buf[at + 4..], size as u32);
        let p = &mut self.buf[at + 8..at + size];
        p.fill(0);
        self.len = at + size;
        Ok(p)
    }

    pub fn cmdline(&mut self, s: &[u8]) -> Result<(), Full> {
        let p = self.tag(TAG_CMDLINE, s.len() + 1)?;
        p[..s.len()].copy_from_slice(s);
        Ok(())
    }

    /// `[start, end)` physical, below 4 GiB.
    pub fn module(&mut self, start: u32, end: u32, name: &[u8]) -> Result<(), Full> {
        let p = self.tag(TAG_MODULE, 8 + name.len() + 1)?;
        put_u32(p, start);
        put_u32(&mut p[4..], end);
        p[8..8 + name.len()].copy_from_slice(name);
        Ok(())
    }

    /// A direct-colour framebuffer (type 1), `bpp` bits per pixel; the colour field positions are
    /// informative (the kernel passes only address, pitch, width, height, bpp and type on).
    pub fn framebuffer(&mut self, addr: u64, pitch: u32, width: u32, height: u32, bpp: u8, rgb_pos: [u8; 3]) -> Result<(), Full> {
        let p = self.tag(TAG_FB, 8 + 4 + 4 + 4 + 1 + 1 + 2 + 6)?;
        put_u64(p, addr);
        put_u32(&mut p[8..], pitch);
        put_u32(&mut p[12..], width);
        put_u32(&mut p[16..], height);
        p[20] = bpp;
        p[21] = 1;
        // colour info: position, size of red, green, blue
        for (i, pos) in rgb_pos.iter().enumerate() {
            p[24 + 2 * i] = *pos;
            p[25 + 2 * i] = 8;
        }
        Ok(())
    }

    /// The RSDP as the firmware has it: 20 bytes (ACPI 1.0, tag 14) or 36 bytes (ACPI 2.0+, tag 15).
    /// The kernel checks the payload length exactly (`ACPI_V1_SIZE`, `sizeof(acpi_rsdp_t)` = 36).
    pub fn acpi_rsdp(&mut self, rsdp: &[u8]) -> Result<(), Full> {
        let ty = match rsdp.len() {
            20 => TAG_ACPI_1,
            36 => TAG_ACPI_2,
            _ => return Err(Full),
        };
        let p = self.tag(ty, rsdp.len())?;
        p.copy_from_slice(rsdp);
        Ok(())
    }

    pub fn mmap(&mut self, entries: &[MmapEntry]) -> Result<(), Full> {
        let p = self.tag(TAG_MEMORY, 8 + 24 * entries.len())?;
        put_u32(p, 24); // entry_size
        put_u32(&mut p[4..], 0); // entry_version
        for (i, e) in entries.iter().enumerate() {
            let q = &mut p[8 + 24 * i..];
            put_u64(q, e.addr);
            put_u64(&mut q[8..], e.len);
            put_u32(&mut q[16..], e.ty);
        }
        Ok(())
    }

    /// The end tag; returns the total size (also written at offset 0).
    pub fn finish(mut self) -> Result<usize, Full> {
        self.tag(TAG_END, 0)?;
        let total = self.len;
        put_u32(self.buf, total as u32);
        Ok(total)
    }
}

/// Sorts `e[..n]` by address (insertion sort: a few hundred entries at most) and merges neighbours
/// of one type. Returns the new count.
pub fn coalesce(e: &mut [MmapEntry], n: usize) -> usize {
    for i in 1..n {
        let mut j = i;
        while j > 0 && e[j - 1].addr > e[j].addr {
            e.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut out = 0;
    for i in 0..n {
        if e[i].len == 0 {
            continue;
        }
        if out > 0 && e[out - 1].ty == e[i].ty && e[out - 1].addr + e[out - 1].len == e[i].addr {
            e[out - 1].len += e[i].len;
        } else {
            e[out] = e[i];
            out += 1;
        }
    }
    out
}
