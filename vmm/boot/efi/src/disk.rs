// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A/B boot from the installed disk (docs/AB_SLOTS.md §3; the layout is the installer's, docs/INSTALLER.md §1):
//! the GPT partition `uno-state` holds two copies of the record, `uno-slot-a` and `uno-slot-b` hold signed
//! images. The decisions are `uno_abstate`'s; this module only reads and writes the disk and the screen.
//!
//! Partitions come from the firmware's EFI_PARTITION_INFO_PROTOCOL (UEFI 2.7, one handle per GPT entry)
//! and are read through that handle's EFI_BLOCK_IO_PROTOCOL (LBA 0 = the partition's first sector).
use core::ptr::NonNull;
use uefi::boot::{self, MemoryType, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, SearchType};
use uefi::proto::media::block::BlockIO;
use uefi::proto::media::partition::PartitionInfo;
use uefi::{guid, Guid, Handle, Status};
use uno_abstate::{copy_offset, decide, image_failed, pick, Boot, Record, Slot, State, RECORD_LEN};
use uno_image::{Header, Verified, PREFIX_LEN};

use crate::image::{self, Fail, Staged};
use crate::screen::{BAD, BRIGHT, DIM, GOOD};
use crate::{print, println};

/// docs/AB_SLOTS.md §1
pub const TYPE_STATE: Guid = guid!("1bd03938-4bd2-4a47-a3a0-7c4e1564e01e");
/// docs/INSTALLER.md §1: both slots, told apart by the GPT name
pub const TYPE_SLOT: Guid = guid!("7a3b1b2c-5e4d-4f60-9a1e-6e766d650001");
const NAME_A: &str = "uno-slot-a";
const NAME_B: &str = "uno-slot-b";
/// The record is written as one whole block of this size (a page: 512-byte and 4096-byte disks alike).
const RECORD_BLOCK: usize = 4096;

/// The partitions the loader needs, as firmware handles.
pub struct Layout {
    pub state: Handle,
    pub slots: [Option<Handle>; 2],
}

/// What the A/B decision booted: the verified image in memory and what to tell the manager.
pub struct Booted {
    pub img: Staged,
    pub v: Verified,
    pub slot: Slot,
    pub version: u64,
    pub last_resort: bool,
    pub record: Record,
}

fn name_is(name: &[uefi::Char16; 36], want: &str) -> bool {
    let mut it = want.encode_utf16();
    for &c in name.iter() {
        let c = u16::from(c);
        match it.next() {
            Some(w) => {
                if c != w {
                    return false;
                }
            }
            None => return c == 0,
        }
    }
    it.next().is_none()
}

/// The GPT partitions of our types among all the firmware knows. `None`: no `uno-state` anywhere (a stick,
/// or a disk that was never installed). Two `uno-state`s (two installed disks) are refused: the loader
/// does not guess.
pub fn find() -> Result<Option<Layout>, Fail> {
    let handles = match boot::locate_handle_buffer(SearchType::from_proto::<PartitionInfo>()) {
        Ok(h) => h,
        Err(e) if e.status() == Status::NOT_FOUND => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut state: Option<Handle> = None;
    let mut slots: [Option<Handle>; 2] = [None, None];
    let mut n_state = 0;
    for &h in handles.iter() {
        // GetProtocol: a look, nothing held open
        let info: ScopedProtocol<PartitionInfo> = match unsafe {
            boot::open_protocol::<PartitionInfo>(
                OpenProtocolParams { handle: h, agent: boot::image_handle(), controller: None },
                OpenProtocolAttributes::GetProtocol,
            )
        } {
            Ok(p) => p,
            Err(_) => continue,
        };
        let Some(gpt) = info.gpt_partition_entry() else { continue };
        let ty = gpt.partition_type_guid;
        let name = gpt.partition_name;
        if ty.0 == TYPE_STATE {
            n_state += 1;
            state = Some(h);
        } else if ty.0 == TYPE_SLOT {
            if name_is(&name, NAME_A) {
                slots[0] = Some(h);
            } else if name_is(&name, NAME_B) {
                slots[1] = Some(h);
            }
        }
    }
    match (n_state, state) {
        (0, _) => Ok(None),
        (1, Some(state)) => Ok(Some(Layout { state, slots })),
        _ => Err("more than one uno-state partition: which disk?".into()),
    }
}

/// A partition open for block I/O.
struct Dev {
    io: ScopedProtocol<BlockIO>,
    media_id: u32,
    bs: u64,
    bytes: u64,
}

#[repr(C, align(4096))]
struct Page([u8; RECORD_BLOCK]);

impl Dev {
    fn open(h: Handle) -> Result<Dev, Fail> {
        let io = boot::open_protocol_exclusive::<BlockIO>(h)?;
        let (bs, last, media_id) = {
            let m = io.media();
            (m.block_size() as u64, m.last_block(), m.media_id())
        };
        if bs == 0 || bs > RECORD_BLOCK as u64 || RECORD_BLOCK as u64 % bs != 0 {
            return Err("the disk's block size is not 512..4096".into());
        }
        Ok(Dev { io, media_id, bs, bytes: (last + 1) * bs })
    }

    /// `off` and `buf.len()` multiples of the block size.
    fn read(&self, off: u64, buf: &mut [u8]) -> Result<(), Fail> {
        self.io.read_blocks(self.media_id, off / self.bs, buf)?;
        Ok(())
    }

    fn write(&mut self, off: u64, buf: &[u8]) -> Result<(), Fail> {
        self.io.write_blocks(self.media_id, off / self.bs, buf)?;
        self.io.flush_blocks()?;
        Ok(())
    }
}

fn copies(dev: &Dev) -> Result<[[u8; RECORD_LEN]; 2], Fail> {
    let mut out = [[0u8; RECORD_LEN]; 2];
    let mut page = Page([0; RECORD_BLOCK]);
    for (i, c) in out.iter_mut().enumerate() {
        dev.read(copy_offset(i as u64), &mut page.0)?;
        c.copy_from_slice(&page.0[..RECORD_LEN]);
    }
    Ok(out)
}

/// One copy, at `copy_offset(seq)`, flushed, then both read back: `pick` must return the record.
fn put_record(dev: &mut Dev, r: &Record) -> Result<(), Fail> {
    let mut page = Page([0; RECORD_BLOCK]);
    page.0[..RECORD_LEN].copy_from_slice(&r.encode());
    dev.write(copy_offset(r.seq), &page.0)?;
    let c = copies(dev)?;
    if pick(&c[0], &c[1]) != Some(*r) {
        return Err("uno-state: the record read back is not the one written".into());
    }
    Ok(())
}

/// Why a slot's image was refused; `code()` goes into the record's `last_fail` (docs/USB_BOOT.md §3).
enum Why {
    Image(uno_image::Error),
    /// The header's version is not the one the record staged.
    Version(u64),
    /// The header names more bytes than the slot has (or fewer than a header).
    Length,
    /// The slot's partition is missing from the GPT.
    NoPartition,
    /// Reading the slot, or getting memory for it.
    Firmware(Status),
    Other(&'static str),
}

impl Why {
    fn code(&self) -> u32 {
        match self {
            Why::Image(e) => 0x1000 + image_code(*e),
            Why::Version(_) => 0x1101,
            Why::Length => 0x1102,
            Why::NoPartition => 0x1103,
            Why::Firmware(_) => 0x1200,
            Why::Other(_) => 0x1300,
        }
    }
}

impl core::fmt::Display for Why {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Why::Image(e) => f.write_str(e.as_str()),
            Why::Version(v) => write!(f, "the image is version {}, not the staged one", v),
            Why::Length => f.write_str("the header's length does not fit the slot"),
            Why::NoPartition => f.write_str("no such slot partition"),
            Why::Firmware(s) => write!(f, "firmware: {:?}", s),
            Why::Other(m) => f.write_str(m),
        }
    }
}

impl From<Fail> for Why {
    fn from(f: Fail) -> Why {
        match f {
            Fail::Image(e) => Why::Image(e),
            Fail::Uefi(s) => Why::Firmware(s),
            Fail::Msg(m) => Why::Other(m),
            Fail::Held(..) => Why::Other("memory held"),
            Fail::NoRoom(..) => Why::Other("not enough contiguous memory below 4 GiB for the slot's image"),
        }
    }
}

/// `uno_image::Error` as a small number, for `last_fail` (the order of the enum in image/verify).
fn image_code(e: uno_image::Error) -> u32 {
    use uno_image::Error::*;
    match e {
        Short => 1,
        UnknownKey => 2,
        BadSignature => 3,
        BadMagic => 4,
        BadFormat => 5,
        Reserved => 6,
        BadCount => 7,
        BadKind => 8,
        DuplicateKind => 9,
        MissingKernel => 10,
        MissingSystem => 11,
        BadName => 12,
        BadLayout => 13,
        FileLength => 14,
        WrongTarget => 15,
        EpochRevoked => 16,
        Rollback => 17,
        LengthMismatch => 18,
        HashMismatch => 19,
    }
}

/// The slot's image into pages below 4 GiB (the header names its length), verified there with
/// `min_version`, its version the staged one.
fn read_slot(h: Option<Handle>, version: u64, min_version: u64) -> Result<(Staged, Verified), Why> {
    let dev = Dev::open(h.ok_or(Why::NoPartition)?)?;
    let mut page = Page([0; RECORD_BLOCK]);
    dev.read(0, &mut page.0)?;
    let prefix: &[u8; PREFIX_LEN] = page.0[..PREFIX_LEN].try_into().unwrap();
    let hdr = Header::decode(uno_image::signed_part(prefix)).map_err(Why::Image)?;
    let len = hdr.file_len();
    if len < PREFIX_LEN as u64 || len > dev.bytes {
        return Err(Why::Length);
    }
    let rounded = (len + dev.bs - 1) / dev.bs * dev.bs;
    let (ptr, pages) = image::place_module(rounded as usize)?;
    let buf = unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), rounded as usize) };
    let mut done = 0u64;
    let mut dots = 0;
    while done < rounded {
        let chunk = (rounded - done).min(4 << 20) as usize;
        dev.read(done, &mut buf[done as usize..done as usize + chunk])?;
        done += chunk as u64;
        if done * 32 / rounded > dots {
            dots += 1;
            print!(".");
        }
    }
    drop(dev);
    let img = Staged { ptr: NonNull::new(ptr.as_ptr()).unwrap(), len: len as usize, pages };
    let v = image::verify(&img, min_version)?;
    if v.header.version != version {
        return Err(Why::Version(v.header.version));
    }
    Ok((img, v))
}

fn state_name(s: State) -> &'static str {
    match s {
        State::Empty => "empty",
        State::Pending => "pending",
        State::Good => "good",
        State::Bad => "bad",
    }
}

fn show_slot(r: &Record, s: Slot) {
    let i = r.slot(s);
    println!(
        "  slot {}: v{} {}, {} tries left, {} boots{}{}",
        s.letter(),
        i.version,
        state_name(i.state),
        i.tries_left,
        i.boots,
        if i.last_fail != 0 { ", last failure code " } else { "" },
        if i.last_fail != 0 { i.last_fail } else { 0 }
    );
}

/// docs/AB_SLOTS.md §3, to the letter: both copies → `pick`; `decide`; the record FIRST (the attempt counts
/// before anything can hang), then the slot's image, verified; a refused image → `image_failed`, written,
/// `decide` again (twice at most). `Boot::Nothing` → both slots on the screen, an error.
pub fn boot(layout: &Layout) -> Result<Booted, Fail> {
    let mut st = Dev::open(layout.state)?;
    println!("uno-state: {} bytes, block {}", st.bytes, st.bs);
    let c = copies(&st)?;
    let mut rec = pick(&c[0], &c[1]).ok_or("UNO: slot state unreadable")?;
    println!("uno-state: seq {}, preferred {}, highest_ok {}", rec.seq, rec.preferred.letter(), rec.highest_ok);
    show_slot(&rec, Slot::A);
    show_slot(&rec, Slot::B);
    for _attempt in 0..3 {
        match decide(&rec) {
            Boot::Nothing => {
                crate::screen::line(BAD, format_args!("UNO: nothing to boot: neither slot has a usable image"));
                show_slot(&rec, Slot::A);
                show_slot(&rec, Slot::B);
                return Err("both slots failed; reinstall from a stick".into());
            }
            Boot::Slot { slot, record, version, min_version, last_resort } => {
                put_record(&mut st, &record)?;
                rec = record;
                if last_resort {
                    crate::screen::line(
                        BRIGHT,
                        format_args!("UNO: both slots failed — starting the last image that worked ({}, v{})", slot.letter(), version),
                    );
                }
                let i = rec.slot(slot);
                print!(
                    "slot {} v{} ({}, {} tries left, boot {}, min_version {}): ",
                    slot.letter(),
                    version,
                    state_name(i.state),
                    i.tries_left,
                    i.boots,
                    min_version
                );
                match read_slot(layout.slots[slot.index()], version, min_version) {
                    Ok((img, v)) => {
                        println!(" {} bytes at {:#x}", img.len, img.paddr());
                        // the line the stand reads (scripts/m1/ab_scenario.py), as uno-abtool's
                        crate::screen::line(
                            GOOD,
                            format_args!(
                                "UNO: booting slot {} v{} ({}, {} tries left, boot {}){}",
                                slot.letter(),
                                version,
                                state_name(i.state),
                                i.tries_left,
                                i.boots,
                                if last_resort { ", last resort" } else { "" }
                            ),
                        );
                        return Ok(Booted { img, v, slot, version, last_resort, record: rec });
                    }
                    Err(why) => {
                        let code = why.code();
                        crate::screen::line(BAD, format_args!("slot {} v{}: image failed: {} (code {:#x})", slot.letter(), version, why, code));
                        rec = image_failed(&rec, slot, code);
                        put_record(&mut st, &rec)?;
                        crate::screen::line(DIM, format_args!("slot {} marked bad (seq {}); deciding again", slot.letter(), rec.seq));
                    }
                }
            }
        }
    }
    Err("three decisions in a row failed".into())
}

/// Facts for the stand: the NVMe controller(s) as the firmware configured them — bus:dev.fn, BAR0, interrupt
/// line and pin (configuration mechanism #1 through 0xCF8/0xCFC). The manager's NVMe driver has BAR0 and the
/// I/O APIC pin baked in (M1S_NVME_BAR0, M1S_NVME_PIN); under OVMF they differ from SeaBIOS's.
pub fn pci_facts() {
    fn cfg_read(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
        let addr: u32 = 0x8000_0000 | (bus as u32) << 16 | (dev as u32) << 11 | (func as u32) << 8 | (off as u32 & 0xfc);
        let v: u32;
        // SAFETY: port I/O on the PCI configuration ports; UEFI applications run with I/O privilege.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0xCF8u16, in("eax") addr, options(nomem, nostack));
            core::arch::asm!("in eax, dx", in("dx") 0xCFCu16, out("eax") v, options(nomem, nostack));
        }
        v
    }
    for bus in 0..=1u8 {
        for dev in 0..32u8 {
            for func in 0..8u8 {
                let id = cfg_read(bus, dev, func, 0);
                if id == 0xffff_ffff {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                if cfg_read(bus, dev, func, 8) >> 8 == 0x01_08_02 {
                    let lo = cfg_read(bus, dev, func, 0x10);
                    // a 64-bit memory BAR (type bits 0b10x): the high dword follows
                    let hi = if lo & 0x7 == 0x4 { cfg_read(bus, dev, func, 0x14) as u64 } else { 0 };
                    let bar0 = hi << 32 | (lo & !0xf) as u64;
                    let irq = cfg_read(bus, dev, func, 0x3c);
                    println!("pci: NVMe {:02x}:{:02x}.{} {:04x}:{:04x} BAR0 {:#x} line {} pin {}", bus, dev, func, id & 0xffff, id >> 16, bar0, irq & 0xff, (irq >> 8) & 0xff);
                }
                if func == 0 && (cfg_read(bus, dev, 0, 0x0c) >> 16) & 0x80 == 0 {
                    break;
                }
            }
        }
    }
}
