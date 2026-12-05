// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm EFI loader (docs/USB_BOOT.md §3). From the firmware to seL4:
//!
//! 1. screen: GOP framebuffer, the manager's console (fb/fbcon.c); facts of the firmware;
//! 2. the signed image: from the disk's A/B slot that `uno-abstate` decides (ab.rs: a disk with the GPT
//!    partition `uno-state`, docs/AB_SLOTS.md §3), else `\uno\uno.img` from the volume we were started
//!    from (the stick); into pages below 4 GiB;
//! 3. verified there: envelope and header (`uno_image::open`), every component's SHA-256 over the
//!    very bytes that are booted; a TEST key is said on the screen;
//! 4. the kernel component (`sel4_32.elf`) parsed; its physical span reserved or checked free;
//! 5. multiboot2 information: command line, the system component as the boot module, framebuffer,
//!    ACPI RSDP, and after ExitBootServices the memory map;
//! 6. the kernel's segments copied in place, the hand-off stub drops to 32-bit protected mode.
//!
//! Diagnostics (docs/BOOT_DIAG.md): everything printed also goes to `\uno\boot.log` on the stick at each step
//! (bootlog.rs); the CPU facts the kernel depends on are checked first (cpu.rs: APIC mode picks `kernel` or
//! `kernel-x2apic`); the screen is the console's GOP in the firmware's own mode unless the image asks for one.
//!
//! Under Secure Boot the loader is started by shim as `grubx64.efi` (docs/USB_BOOT.md §4): signed with the
//! MOK certificate the owner enrolled, `.sbat` section below, NX_COMPAT from the linker.
#![no_std]
#![no_main]

mod bootlog;
mod cpu;
mod devkey;
mod disk;
mod elf32;
mod handoff;
mod image;
mod mb2;
mod screen;

use core::fmt::Write as _;
use core::mem::ManuallyDrop;
use uefi::boot::{self, AllocateType, MemoryType, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol, SearchType};
use uefi::mem::memory_map::{MemoryMap, MemoryMapOwned};
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::runtime::{self, VariableVendor};
use uefi::table::cfg::{ACPI2_GUID, ACPI_GUID};
use uefi::{cstr16, entry, Handle, Identify, Status};
use uno_image::Kind;

use image::Fail;
use screen::{Buf, BAD, BRIGHT, DIM, GOOD, TITLE};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// SBAT, shim's generation-based revocation (docs/USB_BOOT.md §4): shim 15.3+ refuses a second stage
/// without a `.sbat` section. `uno-boot` generation 1; the shim CSV header line comes first.
const SBAT_TEXT: &str = concat!(
    "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n",
    "uno-boot,1,Uno,uno-efi-loader,", env!("CARGO_PKG_VERSION"), ",https://uno.place/boot\n"
);
/// shim refuses a PE whose section has PointerToRawData inside the headers ("Section N is inside image
/// headers", EFI_UNSUPPORTED). lld-link gives an all-zero `.data` no file bytes at all (PointerToRawData 0):
/// one initialised byte keeps `.data` backed by the file. Read in `header()` so nothing folds it away.
#[used]
static mut DATA_ANCHOR: u8 = 0x5a;

#[used]
#[link_section = ".sbat"]
static SBAT: [u8; SBAT_TEXT.len()] = {
    let mut a = [0u8; SBAT_TEXT.len()];
    let b = SBAT_TEXT.as_bytes();
    let mut i = 0;
    while i < a.len() {
        a[i] = b[i];
        i += 1;
    }
    a
};
const IMAGE_PATH: &uefi::CStr16 = cstr16!("\\uno\\uno.img");
/// The physical band `[lo, hi)` of the system's DMA regions (USB, the broker; E1, manager/sys/ram_band.txt, checked
/// against this line by scripts/m1/ram_band_check.py and by build.rs when the file is in the tree). Must be RAM here
/// (checked before ExitBootServices), and the loader puts nothing it still needs after the hand-off there
/// (image/ramband, docs/DEVICE_KEY.md §5).
const UNO_RAM_BAND: (u64, u64) = (0x6E00_0000, 0x7000_0000);
/// The information structure's buffer (the memory map can have a few hundred entries).
const MBI_BYTES: usize = 64 << 10;
const MAX_MMAP: usize = 1024;
/// seL4's `MAX_NUM_FREEMEM_REG`: regions above that are dropped by the kernel; we keep the largest.
const MAX_USABLE_HIGH: usize = 16;

/// The screen's facts on the right of the header.
struct Facts {
    secure_boot: Option<bool>,
    setup_mode: Option<bool>,
    gop: (u32, u32, PixelFormat),
}

fn panic_hang() -> ! {
    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    screen::line(BAD, format_args!("UNO loader: internal error: {}", info));
    panic_hang()
}

/// Stops here: the message in inverse, then a halt (the watchdog, when there is one, resets).
fn stop(msg: core::fmt::Arguments) -> ! {
    if screen::ready() {
        // the title's second row still says the last stage ("reading the image"): not what happened
        screen::write_at(1, 0, " STOPPED: nothing booted (the reason is below)", TITLE, true);
    }
    screen::line(BAD, msg);
    screen::line(DIM, format_args!("Nothing booted. Power off, or replace the stick. (This is in \\uno\\boot.log on the stick.)"));
    if !screen::ready() {
        // no screen of ours: the firmware's text console, which may still show
        uefi::system::with_stdout(|o| {
            let _ = writeln!(o, "UNO loader {}: {}", VERSION, msg);
            let _ = writeln!(o, "Nothing booted. The reason is in \\uno\\boot.log on the stick.");
        });
    }
    bootlog::step("stopped");
    // the firmware's 5-minute watchdog would reset into Windows and take the message away
    let _ = boot::set_watchdog_timer(0, 0x10000, None);
    panic_hang()
}

fn gop_pixel(pf: PixelFormat) -> Option<[u8; 3]> {
    match pf {
        PixelFormat::Rgb => Some([0, 8, 16]),
        PixelFormat::Bgr => Some([16, 8, 0]),
        _ => None,
    }
}

/// Takes the GOP: the wanted mode when it exists (else the current one), then our console on it.
/// Returns (framebuffer address, pitch, width, height, format, colour positions).
fn gop_params(h: Handle) -> OpenProtocolParams {
    OpenProtocolParams { handle: h, agent: boot::image_handle(), controller: None }
}

/// The GOP to draw on: the one on the console's handle (what the person sees, as Linux's EFI stub picks), else the
/// first with a 32-bit framebuffer. Every GOP is said (the log tells a laptop with two). Exclusive when the firmware
/// allows, else shared.
fn open_gop(say: bool) -> Result<ScopedProtocol<GraphicsOutput>, Fail> {
    let hb = boot::locate_handle_buffer(SearchType::ByProtocol(&GraphicsOutput::GUID))?;
    let conout = uefi::table::system_table_raw().map(|st| unsafe { (*st.as_ptr()).stdout_handle });
    let (mut on_console, mut first) = (None, None);
    for (i, &h) in hb.iter().enumerate() {
        let mine = conout == Some(h.as_ptr());
        match unsafe { boot::open_protocol::<GraphicsOutput>(gop_params(h), OpenProtocolAttributes::GetProtocol) } {
            Ok(g) => {
                let m = g.current_mode_info();
                let (w, hh) = m.resolution();
                let direct = gop_pixel(m.pixel_format()).is_some();
                if say {
                    print!("GOP {}: {}x{} {:?}{}; modes:", i, w, hh, m.pixel_format(), if mine { " (the console's)" } else { "" });
                    for (k, md) in g.modes().enumerate() {
                        let (mw, mh) = md.info().resolution();
                        print!(" {}x{}", mw, mh);
                        if k >= 40 {
                            print!(" …");
                            break;
                        }
                    }
                    println!();
                }
                if direct && mine && on_console.is_none() {
                    on_console = Some(h);
                }
                if direct && first.is_none() {
                    first = Some(h);
                }
            }
            Err(e) => {
                if say {
                    println!("GOP {}: not opened ({:?}){}", i, e.status(), if mine { " (the console's)" } else { "" });
                }
            }
        }
    }
    let h = on_console.or(first).ok_or("no graphics output with a 32-bit framebuffer")?;
    match boot::open_protocol_exclusive::<GraphicsOutput>(h) {
        Ok(g) => Ok(g),
        Err(e) => {
            if say {
                println!("GOP: exclusive open refused ({:?}): opened shared", e.status());
            }
            Ok(unsafe { boot::open_protocol::<GraphicsOutput>(gop_params(h), OpenProtocolAttributes::GetProtocol) }?)
        }
    }
}

fn take_screen(want: Option<(u32, u32, u32)>, say: bool) -> Result<(u64, u32, u32, u32, PixelFormat), Fail> {
    let mut gop = open_gop(say)?;
    if let Some((w, h, bpp)) = want {
        let cur = gop.current_mode_info();
        let fits = |pf: PixelFormat, (cw, ch): (usize, usize)| gop_pixel(pf).is_some() && bpp == 32 && cw as u32 == w && ch as u32 == h;
        if !fits(cur.pixel_format(), cur.resolution()) {
            let mut pick = None;
            for m in gop.modes() {
                let i = m.info();
                if fits(i.pixel_format(), i.resolution()) {
                    pick = Some(m);
                    break;
                }
            }
            match pick {
                Some(m) => gop.set_mode(&m)?,
                None => println!("video mode {}x{}: the firmware does not offer it", w, h),
            }
        }
    }
    let info = gop.current_mode_info();
    let (w, h) = info.resolution();
    let pf = info.pixel_format();
    if gop_pixel(pf).is_none() {
        return Err("the firmware's video mode is not 32-bit direct colour".into());
    }
    let pitch = (info.stride() * 4) as u32;
    let mut fb = gop.frame_buffer();
    let base = fb.as_mut_ptr();
    if !screen::init(base, w as u32, h as u32, pitch) {
        return Err("the framebuffer geometry is unusable for the console".into());
    }
    Ok((base as u64, pitch, w as u32, h as u32, pf))
}

fn bool_var(name: &uefi::CStr16) -> Option<bool> {
    let mut b = [0u8; 8];
    match runtime::get_variable(name, &VariableVendor::GLOBAL_VARIABLE, &mut b) {
        Ok((v, _)) if !v.is_empty() => Some(v[0] != 0),
        _ => None,
    }
}

fn header(facts: &Facts, right: &str) {
    screen::write_at(0, 0, "", TITLE, true);
    screen::write_at(1, 0, "", TITLE, true);
    let mut t: Buf<96> = Buf::new();
    let _ = write!(t, " UNO loader {}", VERSION);
    // the .data anchor (see DATA_ANCHOR): a volatile read, never printed
    unsafe { core::ptr::read_volatile(&raw const DATA_ANCHOR) };
    screen::write_at(0, 0, t.as_str(), TITLE, false);
    let mut f: Buf<96> = Buf::new();
    let sb = match (facts.secure_boot, facts.setup_mode) {
        (Some(true), Some(true)) => "Secure Boot on, setup mode",
        (Some(true), _) => "Secure Boot on",
        (Some(false), _) => "Secure Boot off",
        (None, _) => "Secure Boot: no variable",
    };
    let _ = write!(f, "{} | {}x{} {:?} ", sb, facts.gop.0, facts.gop.1, facts.gop.2);
    screen::write_right(0, f.as_str(), TITLE);
    let mut r: Buf<128> = Buf::new();
    let _ = write!(r, " {}", right);
    screen::write_at(1, 0, r.as_str(), TITLE, true);
}

/// The RSDP the firmware published (36 bytes for ACPI 2.0+, else the 20 of 1.0).
fn rsdp() -> Option<([u8; 36], usize)> {
    uefi::system::with_config_table(|t| {
        let find = |g| t.iter().find(|e| e.guid == g).map(|e| e.address);
        let (p, n) = match find(ACPI2_GUID) {
            Some(p) => (p, 36),
            None => (find(ACPI_GUID)?, 20),
        };
        let mut out = [0u8; 36];
        unsafe { core::ptr::copy_nonoverlapping(p as *const u8, out.as_mut_ptr(), n) };
        if &out[..8] != b"RSD PTR " {
            return None;
        }
        // revision 0 = 1.0: 20 bytes even from the ACPI 2.0 table entry
        let n = if out[15] == 0 { 20 } else { n };
        Some((out, n))
    })
}

/// RAM for the band check: exactly the types `mb_type` gives the kernel as usable.
fn band_ram(t: MemoryType) -> bool {
    matches!(
        t,
        MemoryType::CONVENTIONAL
            | MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::LOADER_CODE
            | MemoryType::LOADER_DATA
    ) && mb_type(t) == mb2::MEM_USABLE
}

fn mb_type(t: MemoryType) -> u32 {
    match t {
        MemoryType::CONVENTIONAL
        | MemoryType::BOOT_SERVICES_CODE
        | MemoryType::BOOT_SERVICES_DATA
        | MemoryType::LOADER_CODE
        | MemoryType::LOADER_DATA => mb2::MEM_USABLE,
        MemoryType::ACPI_RECLAIM => mb2::MEM_ACPI_RECLAIM,
        MemoryType::ACPI_NON_VOLATILE => mb2::MEM_ACPI_NVS,
        MemoryType::UNUSABLE => mb2::MEM_BAD,
        _ => mb2::MEM_RESERVED,
    }
}

/// Checks that every byte of `[lo, hi)` is memory the kernel may take after ExitBootServices: ours
/// (`reserved` says the span is our allocation), the firmware's boot-time memory, or its ACPI
/// memory. OVMF keeps ACPI NVS at 0x800000..0x900000 (its S3 data), right where seL4's third
/// segment goes; GRUB overwrites it and the kernel runs, so we do too, with a line on the screen:
/// nothing resumes from S3 under seL4, and a cold boot rebuilds it.
fn span_free(map: &MemoryMapOwned, lo: u64, hi: u64, reserved: bool) -> Result<(), Fail> {
    let mut covered = lo;
    // the map is not sorted: sweep until nothing extends `covered`
    loop {
        let mut progressed = false;
        for d in map.entries() {
            let s = d.phys_start;
            let e = s + d.page_count * 4096;
            if s <= covered && e > covered {
                let ok = match d.ty {
                    MemoryType::CONVENTIONAL | MemoryType::BOOT_SERVICES_CODE | MemoryType::BOOT_SERVICES_DATA => true,
                    MemoryType::LOADER_DATA => reserved,
                    MemoryType::ACPI_NON_VOLATILE | MemoryType::ACPI_RECLAIM => {
                        println!("kernel: overwrites the firmware's {:?} at {:#x}..{:#x} (as GRUB does; no S3 under seL4)", d.ty, s.max(lo), e.min(hi));
                        true
                    }
                    _ => false,
                };
                if !ok {
                    return Err(Fail::Held(d.ty, s, e));
                }
                covered = e;
                progressed = true;
                if covered >= hi {
                    return Ok(());
                }
            }
        }
        if !progressed {
            return Err("the kernel's addresses are not in the memory map".into());
        }
    }
}

/// Checks that `[lo, hi)` is RAM free at exit (Conventional, the firmware's boot-time memory, or the loader's own
/// reservation `ours` from [`image::place_module`]): where the kernel copies the userland image. `Err` names the
/// first other thing there, `None` when the map has a hole.
fn span_ram(map: &MemoryMapOwned, lo: u64, hi: u64, ours: (u64, u64)) -> Result<(), Option<(MemoryType, u64, u64)>> {
    let mut covered = lo;
    loop {
        let mut progressed = false;
        for d in map.entries() {
            let s = d.phys_start;
            let e = s + d.page_count * 4096;
            if s <= covered && e > covered {
                match d.ty {
                    MemoryType::CONVENTIONAL | MemoryType::BOOT_SERVICES_CODE | MemoryType::BOOT_SERVICES_DATA => {}
                    // our reservation: the part of [covered, hi) in this descriptor must lie inside it
                    MemoryType::LOADER_DATA if covered >= ours.0 && e.min(hi) <= ours.1 => {}
                    t => return Err(Some((t, s.max(lo), e.min(hi)))),
                }
                covered = e;
                progressed = true;
                if covered >= hi {
                    return Ok(());
                }
            }
        }
        if !progressed {
            return Err(None);
        }
    }
}

/// The post-exit map as multiboot2 entries: sorted, merged; the usable regions above 1 MiB capped
/// at the kernel's limit (the smallest become reserved).
/// The 32-bit kernel (`sel4_32.elf`) must not be told about memory at 4 GiB and above: it would place the
/// userland image there (q35 with 2 GiB below 4 GiB did exactly that: `p_start=0x100000000`, then a reset).
const KERNEL_PADDR_LIMIT: u64 = 1 << 32;

fn mmap_entries(map: &MemoryMapOwned, out: &mut [mb2::MmapEntry; MAX_MMAP], limit: u64) -> usize {
    let mut n = 0;
    for d in map.entries() {
        if n == MAX_MMAP {
            break;
        }
        let (addr, end) = (d.phys_start, d.phys_start + d.page_count * 4096);
        if addr >= limit {
            continue;
        }
        out[n] = mb2::MmapEntry { addr, len: end.min(limit) - addr, ty: mb_type(d.ty) };
        n += 1;
    }
    let mut n = mb2::coalesce(out, n);
    loop {
        let usable_high = out[..n].iter().filter(|e| e.ty == mb2::MEM_USABLE && e.addr >= 0x10_0000).count();
        if usable_high <= MAX_USABLE_HIGH {
            break;
        }
        let (i, _) = out[..n]
            .iter()
            .enumerate()
            .filter(|(_, e)| e.ty == mb2::MEM_USABLE && e.addr >= 0x10_0000)
            .min_by_key(|(_, e)| e.len)
            .unwrap();
        out[i].ty = mb2::MEM_RESERVED;
        n = mb2::coalesce(out, n);
    }
    n
}

fn run() -> Result<core::convert::Infallible, Fail> {
    screen::com1_putc(b'\n');
    println!("UNO loader {}: start", VERSION);

    // 1. the screen as the firmware left it (a laptop panel's own mode: 30.11 a ThinkBook stayed dark after a
    //    1024x768 switch, docs/BOOT_DIAG.md §3); the image's variant.conf may ask for a mode below
    let (mut fb_addr, mut pitch, mut w, mut h, mut pf) = match take_screen(None, true) {
        Ok(s) => s,
        Err(e) => {
            println!("screen: {}", e);
            bootlog::step("screen-failed");
            return Err(e);
        }
    };
    let mut facts = Facts { secure_boot: bool_var(cstr16!("SecureBoot")), setup_mode: bool_var(cstr16!("SetupMode")), gop: (w, h, pf) };
    header(&facts, "reading the image");
    let fw = uefi::system::firmware_vendor();
    let rev = uefi::system::firmware_revision();
    println!("firmware: {} rev {}.{}, UEFI {}", fw, rev >> 16, rev & 0xffff, uefi::system::uefi_revision());
    // the title row says it too, but only the log survives a dark screen
    println!("secure boot: {:?}, setup mode: {:?}", facts.secure_boot, facts.setup_mode);
    println!("screen: {}x{} pitch {} {:?} at {:#x}", w, h, pitch, pf, fb_addr);
    if let Ok(t) = runtime::get_time() {
        println!("firmware clock: {:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second());
    }
    bootlog::previous();
    bootlog::step("screen");

    // the CPU facts the kernel depends on (cpu.rs): stop now with a sentence instead of a dark screen later
    let mut cpu = cpu::facts();
    if let Some(why) = cpu::refusal(&cpu) {
        return Err(Fail::Msg(why));
    }
    if let Some(warn) = cpu::vtx_warning(&cpu) {
        screen::line(BAD, format_args!("UNO: {}", warn));
        bootlog::step("cpu-warning");
        boot::stall(10_000_000);
    }
    bootlog::step("cpu");

    // 2. the kernel's addresses first, so none of our other pages lands there
    let kspan_pages = (0x100_0000 - 0x10_0000) / 4096;
    let kspan_reserved = boot::allocate_pages(AllocateType::Address(0x10_0000), MemoryType::LOADER_DATA, kspan_pages).is_ok();
    println!("kernel space 1..16 MiB: {}", if kspan_reserved { "reserved" } else { "held by the firmware, checked at exit" });

    // 3. the image: the stick's file when the volume we were started from has it (the installer's stick);
    //    else the disk's A/B slot (disk.rs: the GPT partition uno-state and the slots, docs/AB_SLOTS.md §3)
    disk::pci_facts();
    let mut slot_tag: Buf<8> = Buf::new();
    print!("image {}: ", IMAGE_PATH);
    // staged low (image::place_module, for the stick's file and the disk's slot alike): the kernel copies the
    // userland image to the first page above the boot module, so the RAM after the module must hold as much
    // again; checked once more at exit
    let (mut img, v) = match image::read_from_esp(IMAGE_PATH) {
        Ok(mut img) => {
            println!(" {} bytes at {:#x}", img.len, img.paddr());
            let _ = slot_tag.write_str("usb");
            bootlog::step("image-read");
            let v = image::verify(&img, 0)?;
            // the live stick (a system with the broker booted straight from the stick): its key on the stick's
            // own ESP; the installer has no block of its own and gets none (docs/DEVICE_KEY.md §2)
            devkey::apply(&mut img, &v, devkey::Origin::Stick);
            (img, v)
        }
        Err(Fail::Uefi(Status::NOT_FOUND)) => {
            println!("none: the A/B slots of the disk");
            let layout = disk::find()?.ok_or("no \\uno\\uno.img on this volume and no disk with uno-state")?;
            let mut d = disk::boot(&layout)?;
            // the device key into the verified copy of the system (docs/DEVICE_KEY.md)
            devkey::apply(&mut d.img, &d.v, devkey::Origin::Disk(layout.state));
            let _ = write!(slot_tag, "{}", d.slot.letter());
            (d.img, d.v)
        }
        Err(e) => return Err(e),
    };
    let hdr = &v.header;
    screen::line(
        if v.test_key { BRIGHT } else { GOOD },
        format_args!(
            "signature OK: key {:02x}{:02x}{:02x}{:02x}{} version {} epoch {} target {} build '{}'",
            v.key_id[0],
            v.key_id[1],
            v.key_id[2],
            v.key_id[3],
            if v.test_key { " (TEST key: QEMU only)" } else { "" },
            hdr.version,
            hdr.epoch,
            hdr.target_str(),
            hdr.build_str()
        ),
    );
    for c in hdr.components() {
        println!("  {}: {} bytes at +{:#x}, sha256 {:02x}{:02x}{:02x}{:02x}… OK", c.kind.name(), c.len, c.offset, c.sha256[0], c.sha256[1], c.sha256[2], c.sha256[3]);
    }
    let conf = match image::component(&img, &v, Kind::Data) {
        Some(d) => image::Conf::parse(d),
        None => image::Conf::parse(b""),
    };
    bootlog::step("image-verified");
    if conf.test_x2apic {
        if v.test_key {
            cpu::test_enter_x2apic(&mut cpu);
        } else {
            println!("UNO_TEST_X2APIC ignored: not a TEST image");
        }
    }

    // 4. the video mode the variant wants
    if let Some((vw, vh, _)) = conf.video {
        if vw != w || vh != h {
            match take_screen(conf.video, false) {
                Ok(s) => {
                    (fb_addr, pitch, w, h, pf) = s;
                    facts.gop = (w, h, pf);
                    header(&facts, "image verified");
                    println!("screen: {}x{} pitch {} {:?} at {:#x} (variant.conf UNO_VIDEO)", w, h, pitch, pf, fb_addr);
                }
                Err(e) => println!("video mode {}x{} not set: {}; staying at {}x{}", vw, vh, e, w, h),
            }
        }
    }

    // the broker's screen block: the pixel format of the mode it gets (uno_devkey::screen, docs/DEVICE_KEY.md §6)
    devkey::screen(&mut img, &v, pf);
    // the kernel for the APIC mode the firmware left: an xAPIC seL4 halts on x2APIC firmware (cpu.rs)
    let kernel = if cpu.x2apic_mode {
        match image::component(&img, &v, Kind::KernelX2apic) {
            Some(k) => {
                println!("kernel: x2APIC (the firmware left the APIC in x2APIC mode)");
                k
            }
            None => return Err("the firmware left the APIC in x2APIC mode and this image has no x2APIC kernel".into()),
        }
    } else {
        println!("kernel: xAPIC{}", if v.header.component(Kind::KernelX2apic).is_some() { " (the image also has an x2APIC one)" } else { "" });
        image::component(&img, &v, Kind::Kernel).ok_or("the image has no kernel component")?
    };
    let system = image::component(&img, &v, Kind::System).ok_or("the image has no system component")?;

    // 5. the kernel
    let elf = elf32::parse(kernel)?;
    let (klo, khi) = elf.span();
    println!("kernel: entry {:#x}, {} segments, {:#x}..{:#x}", elf.entry, elf.nsegs, klo, khi);
    if khi > 0x100_0000 && kspan_reserved {
        // beyond our reservation: the rest must be free at exit (checked below)
        println!("kernel: ends above 16 MiB, the rest is checked at exit");
    }
    let sys_start = system.as_ptr() as u64;
    let sys_end = sys_start + system.len() as u64;
    if sys_end > 0xffff_ffff {
        return Err("the system component is above 4 GiB".into());
    }
    if sys_start < khi && sys_end > klo {
        return Err("the image's pages overlap the kernel's addresses".into());
    }

    // 6. the pages below 4 GiB for the information structure and the hand-off stub
    let (mbi_ptr, _) = image::alloc_low(MBI_BYTES, MemoryType::LOADER_DATA)?;
    let (stub_ptr, _) = image::alloc_low(4096, MemoryType::LOADER_CODE)?;
    let mbi_buf = unsafe { core::slice::from_raw_parts_mut(mbi_ptr.as_ptr(), MBI_BYTES) };
    // what the kernel still reads after the hand-off is outside the DMA band (image::alloc_below, image::place_module)
    for (what, lo, n) in [("module", img.paddr(), img.pages as u64 * 4096), ("info", mbi_ptr.as_ptr() as u64, MBI_BYTES as u64), ("stub", stub_ptr.as_ptr() as u64, 4096)] {
        if uno_ramband::overlaps(lo, lo + n, UNO_RAM_BAND) {
            return Err(Fail::Msg(match what {
                "module" => "the boot module is in the DMA band",
                "info" => "the multiboot2 information is in the DMA band",
                _ => "the hand-off stub is in the DMA band",
            }));
        }
    }

    // the command line: the variant's args, then where we booted from
    let mut cmd: Buf<400> = Buf::new();
    let _ = cmd.write_str(core::str::from_utf8(conf.args()).unwrap_or(""));
    let _ = write!(cmd, " uno.slot={} uno.version={}", slot_tag.as_str(), hdr.version);
    println!("cmdline: {}", cmd.as_str());

    let acpi = rsdp();
    match &acpi {
        Some((r, n)) => println!("ACPI RSDP: revision {}, {} bytes, OEM {}", r[15], n, core::str::from_utf8(&r[9..15]).unwrap_or("?")),
        None => println!("ACPI RSDP: none in the configuration table"),
    }

    // a dry run of the memory map: its size and the kernel's span
    let pre = boot::memory_map(MemoryType::LOADER_DATA)?;
    println!("memory map: {} entries; below 16 MiB:", pre.len());
    for d in pre.entries().filter(|d| d.phys_start < 0x100_0000) {
        println!("  {:#010x}..{:#010x} {:?}", d.phys_start, d.phys_start + d.page_count * 4096, d.ty);
    }
    if pre.len() > MAX_MMAP {
        return Err("the memory map has more entries than the loader holds".into());
    }
    let above: u64 = pre
        .entries()
        .filter(|d| d.phys_start + d.page_count * 4096 > KERNEL_PADDR_LIMIT)
        .map(|d| d.phys_start + d.page_count * 4096 - d.phys_start.max(KERNEL_PADDR_LIMIT))
        .sum();
    if above > 0 {
        println!("memory at 4 GiB and above: {} MiB, not given to the 32-bit kernel", above >> 20);
    }
    span_free(&pre, klo, khi, kspan_reserved)?;
    // the system's DMA band must be RAM here (image/ramband, docs/DEVICE_KEY.md §5): seL4 would hand firmware memory
    // there out as device memory without a word, and the system hangs with no network (q35 + SMM: TSEG)
    let (blo, bhi) = UNO_RAM_BAND;
    let band = pre.entries().map(|d| (d.phys_start, d.phys_start + d.page_count * 4096, d.ty));
    if let Err(e) = uno_ramband::check(band, blo, bhi, band_ram) {
        screen::line(BAD, format_args!("UNO: this laptop's memory map has firmware memory at {:#x}: the system cannot run here", e.addr()));
        match e {
            uno_ramband::NotRam::Held(_, t) => println!("  memory type {:?} there; the system needs RAM at {:#x}..{:#x}", t, blo, bhi),
            uno_ramband::NotRam::Hole(_) => println!("  no memory there at all; the system needs RAM at {:#x}..{:#x}", blo, bhi),
        }
        return Err("nothing booted: the system's DMA band is not RAM on this machine".into());
    }
    println!("DMA band {:#x}..{:#x}: RAM", blo, bhi);
    // the kernel's copy of the userland image: the pages right after the module must be RAM
    let ulo = (sys_end + 4095) & !4095;
    let uhi = ulo + image::userland_need(system.len());
    if uhi > KERNEL_PADDR_LIMIT {
        return Err(Fail::NoRoom((uhi - sys_start) >> 20, None));
    }
    let ours = (img.paddr(), img.paddr() + img.pages as u64 * 4096);
    if let Err(held) = span_ram(&pre, ulo, uhi, ours) {
        return Err(Fail::NoRoom((uhi - sys_start) >> 20, held));
    }
    println!("userland copy: {:#x}..{:#x} is free RAM (the kernel puts it right after the module)", ulo, uhi);
    drop(pre);

    header(&facts, "starting seL4");
    screen::line(GOOD, format_args!("booting seL4: module {:#x}..{:#x}, info at {:#x}", sys_start, sys_end, mbi_ptr.as_ptr() as u64));
    // the file's last words: after this the firmware's file system is gone (bootlog.rs)
    bootlog::last_step("exit-boot-services");
    boot::stall(300_000);

    // 7. no way back from here: no boot services, no allocation, the screen stays ours (identity map)
    let map = ManuallyDrop::new(unsafe { boot::exit_boot_services(None) });
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    static mut MMAP: [mb2::MmapEntry; MAX_MMAP] = [mb2::MmapEntry { addr: 0, len: 0, ty: 0 }; MAX_MMAP];
    let entries = unsafe { &mut *(&raw mut MMAP) };
    let n = mmap_entries(&map, entries, KERNEL_PADDR_LIMIT);
    let mut b = mb2::Builder::new(mbi_buf);
    let full = |_: mb2::Full| Fail::Msg("the multiboot2 information does not fit its buffer");
    b.cmdline(cmd.as_str().as_bytes()).map_err(full)?;
    b.module(sys_start as u32, sys_end as u32, b"loader.img").map_err(full)?;
    b.framebuffer(fb_addr, pitch, w, h, 32, gop_pixel(pf).unwrap_or([16, 8, 0])).map_err(full)?;
    if let Some((r, len)) = &acpi {
        b.acpi_rsdp(&r[..*len]).map_err(full)?;
    }
    b.mmap(&entries[..n]).map_err(full)?;
    b.finish().map_err(full)?;
    unsafe {
        elf.load(kernel);
        handoff::jump(stub_ptr.as_ptr(), mbi_ptr.as_ptr() as u32, elf.entry);
    }
}

#[entry]
fn main() -> Status {
    match run() {
        Ok(never) => match never {},
        Err(e) => stop(format_args!("UNO loader: {}", e)),
    }
}
