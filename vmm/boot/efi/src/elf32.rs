// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The kernel component is seL4's `sel4_32.elf`: a 32-bit i386 ELF wrapper around the 64-bit kernel,
//! entered in 32-bit protected mode (multiboot). Program headers only; segments go to `p_paddr`.

#[derive(Clone, Copy, Debug, Default)]
pub struct Segment {
    pub offset: usize,
    pub filesz: usize,
    pub memsz: usize,
    pub paddr: u32,
}

pub const MAX_SEGMENTS: usize = 8;

#[derive(Clone, Copy, Debug, Default)]
pub struct Elf32 {
    pub entry: u32,
    pub segs: [Segment; MAX_SEGMENTS],
    pub nsegs: usize,
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn parse(b: &[u8]) -> Result<Elf32, &'static str> {
    if b.len() < 52 || b[..4] != [0x7f, b'E', b'L', b'F'] {
        return Err("kernel: not an ELF file");
    }
    if b[4] != 1 || b[5] != 1 {
        return Err("kernel: not a little-endian 32-bit ELF (seL4's sel4_32.elf is)");
    }
    if u16_at(b, 16) != 2 || u16_at(b, 18) != 3 {
        return Err("kernel: not an i386 executable");
    }
    let entry = u32_at(b, 24);
    let phoff = u32_at(b, 28) as usize;
    let phentsize = u16_at(b, 42) as usize;
    let phnum = u16_at(b, 44) as usize;
    if phentsize < 32 || phnum == 0 || phoff.checked_add(phentsize * phnum).map_or(true, |e| e > b.len()) {
        return Err("kernel: program headers out of the file");
    }
    let mut elf = Elf32 { entry, ..Default::default() };
    for i in 0..phnum {
        let ph = &b[phoff + i * phentsize..];
        if u32_at(ph, 0) != 1 {
            continue; // not PT_LOAD
        }
        let offset = u32_at(ph, 4) as usize;
        let paddr = u32_at(ph, 12);
        let filesz = u32_at(ph, 16) as usize;
        let memsz = u32_at(ph, 20) as usize;
        if memsz == 0 {
            continue;
        }
        if filesz > memsz || offset.checked_add(filesz).map_or(true, |e| e > b.len()) {
            return Err("kernel: a segment is out of the file");
        }
        if (paddr as u64) + (memsz as u64) > 0x1_0000_0000 {
            return Err("kernel: a segment is above 4 GiB");
        }
        if paddr < 0x10_0000 {
            return Err("kernel: a segment below 1 MiB (the firmware's and the BIOS area)");
        }
        if elf.nsegs == MAX_SEGMENTS {
            return Err("kernel: too many segments");
        }
        elf.segs[elf.nsegs] = Segment { offset, filesz, memsz, paddr };
        elf.nsegs += 1;
    }
    if elf.nsegs == 0 {
        return Err("kernel: no loadable segment");
    }
    Ok(elf)
}

impl Elf32 {
    /// Physical span `[lo, hi)` of all segments.
    pub fn span(&self) -> (u64, u64) {
        let mut lo = u64::MAX;
        let mut hi = 0;
        for s in &self.segs[..self.nsegs] {
            lo = lo.min(s.paddr as u64);
            hi = hi.max(s.paddr as u64 + s.memsz as u64);
        }
        (lo, hi)
    }

    /// Copies the segments from the file bytes to their physical addresses and zeroes the rest.
    /// Only after ExitBootServices and only once the span was checked to be free (main.rs).
    pub unsafe fn load(&self, file: &[u8]) {
        for s in &self.segs[..self.nsegs] {
            let dst = s.paddr as usize as *mut u8;
            core::ptr::copy(file.as_ptr().add(s.offset), dst, s.filesz);
            core::ptr::write_bytes(dst.add(s.filesz), 0, s.memsz - s.filesz);
        }
    }
}
