// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The device key (docs/DEVICE_KEY.md), the firmware side: `\uno\device.key` on the ESP this loader was started
//! from, made here on the first boot from the disk (EFI_RNG_PROTOCOL and RDRAND, mixed by `uno_devkey::mix`),
//! and written into the verified copy of the system component in memory (`uno_devkey::write_key`) for the Spark
//! broker. Two paths call [`apply`] (main.rs): the disk's A/B slot (the file on the disk's ESP, only when the
//! loader was started from that disk) and the live stick (`\uno\uno.img` booted from the stick, the file on the
//! stick's own ESP). The installer's stick has no block of its own (the one in the payload it installs is not
//! counted, `uno_devkey::find`), so it gets no key.
//!
//! The key is never printed, hashed for a log, or kept: the lines say "created", "loaded" or why not, and every
//! buffer that held it is zeroed once it is copied into the system component.
use core::sync::atomic::{compiler_fence, Ordering};
use uefi::boot::{self, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol};
use uefi::proto::device_path::{DevicePath, DevicePathNode, DeviceSubType, DeviceType};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileInfo, FileMode, RegularFile};
use uefi::proto::rng::Rng;
use uefi::{cstr16, CStr16, Handle, Status};
use uno_devkey::{check_file, mix, write_key, Block, FileBad, Key, Sources, BLOCK_LEN, FILE_LEN};
use uno_image::{Kind, Verified};

use crate::image::Staged;
use crate::screen::{BAD, BRIGHT, GOOD};
use crate::println;

const DIR: &CStr16 = cstr16!("\\uno");
const PATH: &CStr16 = cstr16!("\\uno\\device.key");

/// Zeros, so the compiler does not drop the stores as dead.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Why there is no key this boot (said on the screen and COM1; never the key itself).
enum NoKey {
    NoRandom,
    Damaged(FileBad),
    NotRegular,
    Unreadable(Status),
    Create(&'static str, Status),
    ReadBack(bool),
}

impl core::fmt::Display for NoKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NoKey::NoRandom => f.write_str("no random source: no device key"),
            NoKey::Damaged(FileBad::Length(n)) => write!(f, "\\uno\\device.key is damaged ({} bytes, not {}): left as it is", n, FILE_LEN),
            NoKey::Damaged(FileBad::Zeros) => f.write_str("\\uno\\device.key is damaged (all zeros): left as it is"),
            NoKey::NotRegular => f.write_str("\\uno\\device.key is a directory: left as it is"),
            NoKey::Unreadable(s) => write!(f, "\\uno\\device.key unreadable: {:?}", s),
            NoKey::Create(what, s) => write!(f, "not created: {}: {:?}", what, s),
            NoKey::ReadBack(removed) => write!(
                f,
                "not created: the file read back is not what was written ({})",
                if *removed { "removed, the next boot makes a new one" } else { "could not remove it" }
            ),
        }
    }
}

enum Got {
    Created(Sources),
    Loaded,
}

/// A handle's device path, looked at (nothing held open).
fn device_path(h: Handle) -> Option<ScopedProtocol<DevicePath>> {
    unsafe {
        boot::open_protocol::<DevicePath>(
            OpenProtocolParams { handle: h, agent: boot::image_handle(), controller: None },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .ok()
}

fn node_bytes(n: &DevicePathNode) -> &[u8] {
    // SAFETY: a node is `length` bytes from its header (UEFI 2.10 §10.2)
    unsafe { core::slice::from_raw_parts(n.as_ffi_ptr().cast::<u8>(), n.length() as usize) }
}

/// The ESP the loader was started from is a partition of the disk that holds `uno-state`: both device paths are the
/// same up to their HardDrive() node. A stick without `\uno\uno.img` falls through to the disk's slots too; the key
/// is the disk's and must not go to (or come from) the stick.
fn started_from(state: Handle) -> bool {
    let Ok(li) = (unsafe {
        boot::open_protocol::<LoadedImage>(
            OpenProtocolParams { handle: boot::image_handle(), agent: boot::image_handle(), controller: None },
            OpenProtocolAttributes::GetProtocol,
        )
    }) else {
        return false;
    };
    let (Some(ours), Some(disk)) = (li.device().and_then(device_path), device_path(state)) else { return false };
    let hd = |n: &DevicePathNode| n.full_type() == (DeviceType::MEDIA, DeviceSubType::MEDIA_HARD_DRIVE);
    let (mut a, mut b) = (ours.node_iter(), disk.node_iter());
    loop {
        let (Some(x), Some(y)) = (a.next(), b.next()) else { return false };
        if hd(x) && hd(y) {
            return true;
        }
        if node_bytes(x) != node_bytes(y) {
            return false;
        }
    }
}

/// Which boot this is.
#[derive(Clone, Copy)]
pub enum Origin {
    /// The disk's A/B slot; the disk's `uno-state` partition.
    Disk(Handle),
    /// `\uno\uno.img` on the volume the loader was started from (the live stick, or the installer's).
    Stick,
}

/// Into the verified copy of the image in memory, after the signature and the component hashes (docs/AB_SLOTS.md
/// §3); the disk and the signature stay as they are. From the disk the key file is used only when the loader was
/// started from that disk's ESP; from the stick it is the stick's own ESP. Never fails the boot: without a key the system
/// boots, the broker says the line is off.
pub fn apply(img: &mut Staged, v: &Verified, from: Origin) {
    let Some(c) = v.header.component(Kind::System) else { return };
    // verify() checked offset + len <= the file's length
    let sys = &mut img.bytes_mut()[c.offset as usize..(c.offset + c.len) as usize];
    let at = match uno_devkey::find(sys) {
        Block::One(at) => at,
        Block::Absent => {
            // not the marker's text here: the loader binary must not hold it (uno_devkey::unmask)
            println!("device key: the system has no device key block: none passed");
            return;
        }
        Block::OnlyCarried(n) => {
            println!("device key: the system's only key block{} inside the image it installs: none passed", if n == 1 { " is" } else { "s are" });
            return;
        }
        Block::NotBlank(at) => {
            crate::screen::line(BRIGHT, format_args!("UNO: device key: the block at +{:#x} is not the blank {} bytes: none written", at, BLOCK_LEN));
            return;
        }
        Block::Many(n) => {
            crate::screen::line(BRIGHT, format_args!("UNO: device key: {} key blocks in the system, which is the broker's?: none written", n));
            return;
        }
    };
    let stick = match from {
        Origin::Disk(state) => {
            if !started_from(state) {
                crate::screen::line(BRIGHT, format_args!("UNO: device key: the loader was not started from this disk's ESP: none passed"));
                return;
            }
            false
        }
        Origin::Stick => true,
    };
    let mut key: Key = [0; 32];
    match load_or_create(&mut key) {
        Ok(got) => {
            let w = write_key(sys, &key);
            wipe(&mut key);
            if w != Block::One(at) {
                crate::screen::line(BAD, format_args!("UNO: device key: the block moved while writing: none written"));
                return;
            }
            match got {
                Got::Created(src) => {
                    crate::screen::line(GOOD, format_args!("UNO: device key: created{}", if stick { " on the stick" } else { "" }));
                    println!("device key: from {}, kept in {}", src.as_str(), PATH);
                }
                Got::Loaded => crate::screen::line(GOOD, format_args!("UNO: device key: loaded{}", if stick { " from the stick" } else { "" })),
            }
        }
        Err(why) => {
            wipe(&mut key);
            if stick {
                // a read-only stick (WRITE_PROTECTED) lands here: the system runs, the account is not bound
                crate::screen::line(BAD, format_args!("UNO: device key on the stick: {}; booting without a key (no account binding)", why));
            } else {
                crate::screen::line(BAD, format_args!("UNO: device key: {}; booting without a key", why));
            }
        }
    }
}

fn load_or_create(key: &mut Key) -> Result<Got, NoKey> {
    let mut fs = boot::get_image_file_system(boot::image_handle()).map_err(|e| NoKey::Unreadable(e.status()))?;
    let mut root = fs.open_volume().map_err(|e| NoKey::Unreadable(e.status()))?;
    match root.open(PATH, FileMode::Read, FileAttribute::empty()) {
        Ok(h) => {
            let mut f = h.into_regular_file().ok_or(NoKey::NotRegular)?;
            read_key(&mut f, key)?;
            Ok(Got::Loaded)
        }
        Err(e) if e.status() == Status::NOT_FOUND => create(&mut root, key).map(Got::Created),
        Err(e) => Err(NoKey::Unreadable(e.status())),
    }
}

/// The file's 32 bytes into `key`, checked by `uno_devkey::check_file`.
fn read_key(f: &mut RegularFile, key: &mut Key) -> Result<(), NoKey> {
    let mut info_buf = [0u8; 512];
    let len = f.get_info::<FileInfo>(&mut info_buf).map_err(|e| NoKey::Unreadable(e.status()))?.file_size();
    // one byte more than a key: a longer file is told by the size already, this is the second look
    let mut buf = [0u8; FILE_LEN + 1];
    let mut n = 0;
    if len <= FILE_LEN as u64 + 1 {
        while n < buf.len() {
            match f.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) => {
                    wipe(&mut buf);
                    return Err(NoKey::Unreadable(e.status()));
                }
            }
        }
    }
    let r = check_file(len, &buf[..n]);
    wipe(&mut buf);
    match r {
        Ok(mut k) => {
            key.copy_from_slice(&k);
            wipe(&mut k);
            Ok(())
        }
        Err(bad) => Err(NoKey::Damaged(bad)),
    }
}

/// 32 bytes from EFI_RNG_PROTOCOL with the firmware's default algorithm.
fn efi_rng(out: &mut [u8; 32]) -> bool {
    let h = match boot::get_handle_for_protocol::<Rng>() {
        Ok(h) => h,
        Err(_) => {
            println!("device key: no EFI_RNG_PROTOCOL");
            return false;
        }
    };
    let mut rng = match boot::open_protocol_exclusive::<Rng>(h) {
        Ok(r) => r,
        Err(e) => {
            println!("device key: EFI_RNG_PROTOCOL not opened: {:?}", e.status());
            return false;
        }
    };
    match rng.get_rng(None, out) {
        Ok(()) => true,
        Err(e) => {
            println!("device key: EFI_RNG_PROTOCOL failed: {:?}", e.status());
            wipe(out);
            false
        }
    }
}

/// RDRAND when CPUID.1:ECX[30] says the CPU has it; each 64-bit value with up to 10 tries (Intel SDM / the DRNG
/// guide: a CF=0 more than ten times in a row means the generator is broken).
fn rdrand(out: &mut [u8; 32]) -> bool {
    // CPUID is always there on x86_64
    let ecx = core::arch::x86_64::__cpuid(1).ecx;
    if ecx & (1 << 30) == 0 {
        println!("device key: no RDRAND (CPUID.1:ECX[30] clear)");
        return false;
    }
    #[target_feature(enable = "rdrand")]
    unsafe fn step() -> Option<u64> {
        for _ in 0..10 {
            let mut v = 0u64;
            if core::arch::x86_64::_rdrand64_step(&mut v) == 1 {
                return Some(v);
            }
        }
        None
    }
    for w in out.chunks_mut(8) {
        // SAFETY: the CPU has RDRAND (checked above)
        match unsafe { step() } {
            Some(mut v) => {
                w.copy_from_slice(&v.to_le_bytes());
                unsafe { core::ptr::write_volatile(&mut v, 0) };
            }
            None => {
                println!("device key: RDRAND gave nothing in 10 tries");
                wipe(out);
                return false;
            }
        }
    }
    true
}

fn create(root: &mut Directory, key: &mut Key) -> Result<Sources, NoKey> {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let have_rng = efi_rng(&mut a);
    let have_rd = rdrand(&mut b);
    let made = mix(if have_rng { Some(&a) } else { None }, if have_rd { Some(&b) } else { None });
    wipe(&mut a);
    wipe(&mut b);
    let Some((mut k, src)) = made else { return Err(NoKey::NoRandom) };
    key.copy_from_slice(&k);
    wipe(&mut k);
    if (have_rng && src == Sources::RdrandOnly) || (have_rd && src == Sources::RngOnly) {
        println!("device key: a source answered with a stuck value and was left out");
    }

    // \uno, when the ESP has none yet
    match root.open(DIR, FileMode::CreateReadWrite, FileAttribute::DIRECTORY) {
        Ok(d) => {
            if d.into_directory().is_none() {
                return Err(NoKey::Create("\\uno is a file", Status::ACCESS_DENIED));
            }
        }
        Err(e) => return Err(NoKey::Create("the directory \\uno", e.status())),
    }
    let h = root.open(PATH, FileMode::CreateReadWrite, FileAttribute::empty()).map_err(|e| NoKey::Create("opening the file", e.status()))?;
    let mut f = h.into_regular_file().ok_or(NoKey::Create("the file is a directory", Status::ACCESS_DENIED))?;
    // a file cut short would read as "damaged" on every boot after: it was ours, made just now, so it goes
    let w = match f.write(key) {
        Ok(()) => f.flush().map_err(|e| ("flushing", e.status())),
        Err(e) => Err(("writing", e.status())),
    };
    if let Err((what, st)) = w {
        let _ = f.delete();
        wipe(key);
        return Err(NoKey::Create(what, st));
    }
    f.close();

    // read back through a new handle
    let mut back: Key = [0; 32];
    let same = match root.open(PATH, FileMode::Read, FileAttribute::empty()) {
        Ok(h) => match h.into_regular_file() {
            Some(mut f) => read_key(&mut f, &mut back).is_ok() && back == *key,
            None => false,
        },
        Err(_) => false,
    };
    wipe(&mut back);
    if !same {
        wipe(key);
        // likewise: not the key, made a moment ago, nothing is bound to it
        let removed = match root.open(PATH, FileMode::ReadWrite, FileAttribute::empty()) {
            Ok(h) => h.delete().is_ok(),
            Err(_) => false,
        };
        return Err(NoKey::ReadBack(removed));
    }
    Ok(src)
}

/// The screen block (`uno_devkey::screen`, Spark's broker): the GOP pixel format into the verified copy of the system
/// component, on every boot from the stick or the disk, once the video mode is final.
pub fn screen(img: &mut Staged, v: &Verified, pf: uefi::proto::console::gop::PixelFormat) {
    use uefi::proto::console::gop::PixelFormat;
    use uno_devkey::screen::{self as s, Format};
    let Some(c) = v.header.component(Kind::System) else { return };
    let sys = &mut img.bytes_mut()[c.offset as usize..(c.offset + c.len) as usize];
    let f = match pf {
        PixelFormat::Bgr => Format::Bgr,
        PixelFormat::Rgb => Format::Rgb,
        other => {
            println!("UNO: screen: the GOP pixel format is {:?}, neither BGR nor RGB: format 0 (not set) for the broker", other);
            Format::Unset
        }
    };
    match s::write_format(sys, f) {
        Block::One(at) => println!("screen block: format {} ({:?}) at +{:#x}", f as u8, pf, at),
        Block::Absent | Block::OnlyCarried(_) => {}
        Block::NotBlank(at) => {
            crate::screen::line(BRIGHT, format_args!("UNO: screen: the block at +{:#x} is not the {} bytes of the format: none written", at, s::BLOCK_LEN))
        }
        Block::Many(n) => crate::screen::line(BRIGHT, format_args!("UNO: screen: {} screen blocks in the system, which is the broker's?: none written", n)),
    }
}
