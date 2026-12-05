// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Program images of cells: ELF files built into the manager.
//!
//! A cell image is an ordinary libmicrokit program linked with manager/sys/cell.ld: every
//! loadable segment starts on a 2 MiB boundary, so the manager maps it with 2 MiB pages —
//! read-only segments (code, constants, the guest kernel and initrd of a VMM) from frames that
//! all cells of that image share, the writable segment (data, bss) from frames of the cell's own
//! arena. The first bytes of the writable segment are the cell's configuration (`.cell_config`).

pub const LARGE_BITS: u8 = 21;
pub const LARGE: u64 = 1 << LARGE_BITS;
pub const MAX_SEGS: usize = 4;
/// Images live below this address in a cell.
pub const IMAGE_TOP: u64 = 0x4000_0000;

#[derive(Clone, Copy)]
pub struct Seg {
    pub vaddr: u64,
    /// Size in 2 MiB pages.
    pub pages: u32,
    pub writable: bool,
    /// Initialised bytes (the rest of the segment is zero).
    pub file: &'static [u8],
    /// Read-only segments: slot of the first shared frame capability (consecutive slots).
    pub slot: u32,
}

#[derive(Clone, Copy)]
pub struct Image {
    pub entry: u64,
    pub segs: [Option<Seg>; MAX_SEGS],
    /// The image is a VMM: its cells get a VCPU and nested page tables.
    pub vm: bool,
    /// The VMM runs one thread per vCPU (libvmm with the X2 patch): its cells get those threads.
    pub smp: bool,
    /// uno-ctl 1.3: what this VMM build can do (`CELL_CAP_*`), the `caps` word of its `.cell_config`
    /// initialiser; 0 for a test payload or an image without one.
    pub caps: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    NotElf,
    Truncated,
    /// A segment is not 2 MiB-aligned, overlaps another or lies outside the image area.
    Layout,
    TooManySegments,
    NoWritableSegment,
}

fn rd<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N], ImageError> {
    b.get(off..off.checked_add(N).ok_or(ImageError::Truncated)?)
        .and_then(|s| s.try_into().ok())
        .ok_or(ImageError::Truncated)
}

fn u16_at(b: &[u8], off: usize) -> Result<u64, ImageError> {
    Ok(u64::from(u16::from_le_bytes(rd(b, off)?)))
}

fn u32_at(b: &[u8], off: usize) -> Result<u64, ImageError> {
    Ok(u64::from(u32::from_le_bytes(rd(b, off)?)))
}

fn u64_at(b: &[u8], off: usize) -> Result<u64, ImageError> {
    Ok(u64::from_le_bytes(rd(b, off)?))
}

/// Check an ELF64 x86-64 executable against the layout rules and list its segments (shared
/// frames are not created here: `slot` is 0).
pub fn parse(elf: &'static [u8], vm: bool) -> Result<Image, ImageError> {
    if rd::<6>(elf, 0)? != [0x7f, b'E', b'L', b'F', 2, 1] || u16_at(elf, 16)? != 2 || u16_at(elf, 18)? != 62 {
        return Err(ImageError::NotElf);
    }
    let entry = u64_at(elf, 24)?;
    let phoff = u64_at(elf, 32)?;
    let phentsize = u16_at(elf, 54)?;
    let phnum = u16_at(elf, 56)?;
    if phentsize < 56 || phnum > 64 {
        return Err(ImageError::NotElf);
    }
    let mut segs: [Option<Seg>; MAX_SEGS] = [None; MAX_SEGS];
    let mut n = 0;
    let mut prev_end = 0u64;
    let mut writable_seen = false;
    let mut caps = 0;
    for i in 0..phnum {
        let ph = phoff.checked_add(i * phentsize).and_then(|o| usize::try_from(o).ok()).ok_or(ImageError::Truncated)?;
        if u32_at(elf, ph)? != 1 {
            continue; // not PT_LOAD
        }
        let flags = u32_at(elf, ph + 4)?;
        let offset = u64_at(elf, ph + 8)?;
        let vaddr = u64_at(elf, ph + 16)?;
        let filesz = u64_at(elf, ph + 32)?;
        let memsz = u64_at(elf, ph + 40)?;
        if memsz == 0 {
            continue;
        }
        let end = vaddr.checked_add(memsz).ok_or(ImageError::Layout)?;
        if vaddr % LARGE != 0 || vaddr < prev_end || vaddr < LARGE || end > IMAGE_TOP || filesz > memsz {
            return Err(ImageError::Layout);
        }
        let pages = memsz.div_ceil(LARGE);
        prev_end = vaddr + pages * LARGE;
        let file = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(filesz).ok())
            .and_then(|(o, l)| elf.get(o..o.checked_add(l)?))
            .ok_or(ImageError::Truncated)?;
        let writable = flags & 2 != 0;
        // one writable segment, and it is the last: its start is where the cell config goes
        if writable_seen {
            return Err(ImageError::Layout);
        }
        writable_seen = writable;
        if writable {
            // the capability word of `.cell_config`, if the file has it (zero otherwise: bss)
            caps = u64_at(file, crate::backend::CFG_CAPS).unwrap_or(0);
        }
        *segs.get_mut(n).ok_or(ImageError::TooManySegments)? =
            Some(Seg { vaddr, pages: pages as u32, writable, file, slot: 0 });
        n += 1;
    }
    if !writable_seen {
        return Err(ImageError::NoWritableSegment);
    }
    Ok(Image { entry, segs, vm, smp: false, caps })
}

extern "C" {
    /// manager/sys/images.S: `[start, end)` pairs of the built-in images, then a null pair.
    static uno_cell_images: [[usize; 2]; 6];
}

/// The `i`-th image built into the manager, if any.
pub fn builtin(i: usize) -> Option<&'static [u8]> {
    // SAFETY: the table and the byte ranges it names are read-only data emitted by images.S
    // (`.incbin` between the two labels of each pair); they are never written.
    let [start, end] = unsafe { *(*core::ptr::addr_of!(uno_cell_images)).get(i)? };
    let len = span(start, end)?;
    // SAFETY: as above.
    Some(unsafe { core::slice::from_raw_parts(start as *const u8, len) })
}

/// Length of the image between the two labels of a pair; `None` for the null pair (no such image)
/// or a broken one.
pub fn span(start: usize, end: usize) -> Option<usize> {
    if start == 0 || end <= start || end - start > isize::MAX as usize {
        return None;
    }
    Some(end - start)
}
