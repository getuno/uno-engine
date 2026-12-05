// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The signed image (docs/IMAGE_SIGNING.md): read into low pages ([`place_module`]), verified there, booted
//! from there. The data component (kind 3) carries the variant's `variant.conf` (hw/mkvariant.sh):
//! `UNO_KERNEL_ARGS`, `UNO_VIDEO`.
use core::ptr::NonNull;
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap as _;
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode};
use uefi::{CStr16, Status};
use uno_image::{ComponentHasher, Kind, Policy, Verified, PREFIX_LEN};

use crate::print;

pub const TARGET: &[u8] = b"x86_64-uefi-laptop";

/// Pages below 4 GiB holding the whole image file.
pub struct Staged {
    pub ptr: NonNull<u8>,
    pub len: usize,
    /// Pages allocated: the image and, for a module, the room after it where the kernel copies the userland
    /// image ([`place_module`]).
    pub pages: usize,
}

impl Staged {
    pub fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
    /// The device key goes into the verified copy (devkey.rs): after `verify`, before anything is booted.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
    pub fn paddr(&self) -> u64 {
        self.ptr.as_ptr() as u64
    }
}

#[derive(Debug)]
pub enum Fail {
    Uefi(Status),
    Msg(&'static str),
    Image(uno_image::Error),
    /// Memory the kernel needs is of this UEFI type at `[start, end)`.
    Held(MemoryType, u64, u64),
    /// No run of RAM below 4 GiB for the module and the kernel's copy of the userland image: so many MiB
    /// wanted; `Some` names what sits after the module instead.
    NoRoom(u64, Option<(MemoryType, u64, u64)>),
}

impl From<uefi::Error> for Fail {
    fn from(e: uefi::Error) -> Fail {
        Fail::Uefi(e.status())
    }
}
impl From<uno_image::Error> for Fail {
    fn from(e: uno_image::Error) -> Fail {
        Fail::Image(e)
    }
}
impl From<&'static str> for Fail {
    fn from(m: &'static str) -> Fail {
        Fail::Msg(m)
    }
}

impl core::fmt::Display for Fail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Fail::Uefi(s) => write!(f, "firmware: {:?}", s),
            Fail::Msg(m) => f.write_str(m),
            Fail::Image(e) => write!(f, "image: {}", e.as_str()),
            Fail::Held(t, s, e) => write!(f, "the kernel's addresses are held by the firmware: {:?} at {:#x}..{:#x}", t, s, e),
            Fail::NoRoom(mib, None) => write!(f, "not enough contiguous memory below 4 GiB for {} MiB", mib),
            Fail::NoRoom(mib, Some((t, s, e))) => {
                write!(f, "not enough contiguous memory below 4 GiB for {} MiB: {:?} at {:#x}..{:#x} after the module", mib, t, s, e)
            }
        }
    }
}

/// Pages below 4 GiB for `len` bytes (the multiboot2 information, the hand-off stub). The boot module itself goes
/// through [`place_module`]: the kernel copies the userland image right after it.
pub fn alloc_low(len: usize, mem_ty: MemoryType) -> Result<(NonNull<u8>, usize), Fail> {
    alloc_below(len, mem_ty, 0xffff_f000)
}

/// Pages ending below `max` (the firmware picks the highest free ones under it).
/// Never in the system's DMA band (`UNO_RAM_BAND`): what is allocated here is read after the hand-off; when the
/// firmware's highest fit is there, the pages go below the band instead.
pub fn alloc_below(len: usize, mem_ty: MemoryType, max: u64) -> Result<(NonNull<u8>, usize), Fail> {
    let pages = (len + 4095) / 4096;
    let n = pages.max(1);
    let p = boot::allocate_pages(AllocateType::MaxAddress(max), mem_ty, n)?;
    let a = p.as_ptr() as u64;
    if !uno_ramband::overlaps(a, a + n as u64 * 4096, crate::UNO_RAM_BAND) {
        return Ok((p, n));
    }
    unsafe { boot::free_pages(p, n)? };
    let p = boot::allocate_pages(AllocateType::MaxAddress(crate::UNO_RAM_BAND.0 - 1), mem_ty, n)?;
    Ok((p, n))
}

/// The module never goes below this: the kernel's own addresses (1..16 MiB).
pub const MODULE_FLOOR: u64 = 0x100_0000;
/// Room the kernel wants right after the boot module, beyond the image itself: it copies the userland image
/// (the system component, at most the file's size, plus its bss) to the first page above the module, with
/// no check that the pages are RAM.
pub const USERLAND_SLACK: u64 = 16 << 20;

/// Pages for the module: the lowest run of Conventional memory at or above [`MODULE_FLOOR`], below 4 GiB,
/// long enough for the module and the kernel's copy of the userland image after it (as GRUB's low placement
/// gives). The highest fit under 4 GiB is wrong twice over: on q35 the kernel's copy went to 4 GiB
/// (`p_start=0x100000000`, reset), and on `pc` the 161 MiB installer image, staged under the top of RAM,
/// was copied into the firmware's reserved memory (hang after "ELF-loading userland images").
pub fn place_module(len: usize) -> Result<(NonNull<u8>, usize), Fail> {
    let pages = ((len + 4095) / 4096).max(1);
    let need = userland_need(len) + pages as u64 * 4096;
    let map = boot::memory_map(MemoryType::LOADER_DATA)?;
    // the lowest run, never touching the system's DMA band (image/ramband)
    let entries = map.entries().map(|d| (d.phys_start, d.phys_start + d.page_count * 4096, d.ty));
    let best = uno_ramband::place(entries, need, MODULE_FLOOR, 1 << 32, crate::UNO_RAM_BAND, |t| t == MemoryType::CONVENTIONAL);
    drop(map);
    let Some(s) = best else { return Err(Fail::NoRoom(need >> 20, None)) };
    // the module and the room after it in one allocation: otherwise the firmware hands those pages out before
    // exit (QEMU pc + OVMF, 26.11: a LOADER_DATA page right after the 161 MiB installer image). LOADER_DATA is
    // usable memory in the kernel's map, so the kernel still gets the room after the module.
    let total = (need / 4096) as usize;
    let p = boot::allocate_pages(AllocateType::Address(s), MemoryType::LOADER_DATA, total)?;
    Ok((p, total))
}

/// Pages the kernel's copy of a userland image of `len` bytes may take, with the slack.
pub fn userland_need(len: usize) -> u64 {
    ((len as u64 + 4095) & !4095) + USERLAND_SLACK
}

/// Reads `path` from the volume this loader was started from.
pub fn read_from_esp(path: &CStr16) -> Result<Staged, Fail> {
    let mut fs = boot::get_image_file_system(boot::image_handle())?;
    let mut root = fs.open_volume()?;
    let h = root.open(path, FileMode::Read, FileAttribute::empty())?;
    let mut f = h.into_regular_file().ok_or("the image path is a directory")?;
    let mut info_buf = [0u8; 1024];
    let info = f.get_info::<FileInfo>(&mut info_buf).map_err(|e| Fail::Uefi(e.status()))?;
    let len = info.file_size() as usize;
    if len < PREFIX_LEN {
        return Err("the image file is shorter than its header".into());
    }
    if len > (3usize << 30) {
        return Err("the image file is larger than 3 GiB".into());
    }
    let (ptr, pages) = place_module(len)?;
    let buf = unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), len) };
    let mut done = 0;
    let mut dots = 0;
    while done < len {
        let chunk = (len - done).min(4 << 20);
        let n = f.read(&mut buf[done..done + chunk]).map_err(|e| Fail::Uefi(e.status()))?;
        if n == 0 {
            return Err("the image file ended early".into());
        }
        done += n;
        if done * 32 / len > dots {
            dots += 1;
            print!(".");
        }
    }
    Ok(Staged { ptr, len, pages })
}

/// Envelope, header and every component's hash, over the staged bytes (the very bytes booted).
pub fn verify(img: &Staged, min_version: u64) -> Result<Verified, Fail> {
    let bytes = img.bytes();
    let policy = Policy::baked(TARGET, min_version);
    let v = uno_image::open(&bytes[..PREFIX_LEN], bytes.len() as u64, &policy)?;
    for c in v.header.components() {
        // open() checked offset + len <= file_len
        let part = &bytes[c.offset as usize..(c.offset + c.len) as usize];
        let mut h = ComponentHasher::new(c);
        h.update(part)?;
        h.finish()?;
    }
    Ok(v)
}

pub fn component<'a>(img: &'a Staged, v: &Verified, kind: Kind) -> Option<&'a [u8]> {
    let c = v.header.component(kind)?;
    Some(&img.bytes()[c.offset as usize..(c.offset + c.len) as usize])
}

/// What the data component says: the kernel's command line and the wanted video mode.
pub struct Conf {
    pub args: [u8; 256],
    pub args_len: usize,
    pub video: Option<(u32, u32, u32)>,
    /// `UNO_TEST_X2APIC=1`: TEST images only, the loader puts the APIC into x2APIC mode first (cpu.rs).
    pub test_x2apic: bool,
}

impl Conf {
    pub const fn default_args() -> &'static [u8] {
        b"console_port=0x2f8 debug_port=0x2f8"
    }

    pub fn args(&self) -> &[u8] {
        if self.args_len == 0 { Self::default_args() } else { &self.args[..self.args_len] }
    }

    /// `KEY=VALUE` lines, `#` comments, optional quotes; unknown keys ignored.
    pub fn parse(data: &[u8]) -> Conf {
        let mut c = Conf { args: [0; 256], args_len: 0, video: None, test_x2apic: false };
        for line in data.split(|&b| b == b'\n') {
            let line = match line.iter().position(|&b| b == b'#') {
                Some(p) => &line[..p],
                None => line,
            };
            let Some(eq) = line.iter().position(|&b| b == b'=') else { continue };
            let key = trim(&line[..eq]);
            let val = unquote(trim(&line[eq + 1..]));
            match key {
                b"UNO_KERNEL_ARGS" => {
                    if val.iter().all(|&b| b.is_ascii_alphanumeric() || b" _=,.-".contains(&b)) {
                        let n = val.len().min(c.args.len());
                        c.args[..n].copy_from_slice(&val[..n]);
                        c.args_len = n;
                    }
                }
                b"UNO_VIDEO" => {
                    // WxH or WxHxBPP
                    let mut it = val.split(|&b| b == b'x').map(dec);
                    if let (Some(Some(w)), Some(Some(h))) = (it.next(), it.next()) {
                        let bpp = it.next().flatten().unwrap_or(32);
                        c.video = Some((w, h, bpp));
                    }
                }
                b"UNO_TEST_X2APIC" => c.test_x2apic = val == b"1",
                _ => {}
            }
        }
        c
    }
}

fn trim(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && b[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    &b[s..e]
}

fn unquote(b: &[u8]) -> &[u8] {
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] { &b[1..b.len() - 1] } else { b }
}

fn dec(b: &[u8]) -> Option<u32> {
    if b.is_empty() || b.len() > 6 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in b {
        v = v * 10 + (c as char).to_digit(10)?;
    }
    Some(v)
}
