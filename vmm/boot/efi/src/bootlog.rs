// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `\uno\boot.log` on the volume the loader was started from (docs/BOOT_DIAG.md): everything the loader prints, kept
//! in memory and appended to the file at each step, so that a laptop which shows nothing (a dark screen, a reset back
//! into Windows) still leaves on the stick how far the loader got. Read on any computer: the stick's FAT volume.
//!
//! - every byte of `print!`/`println!` lands in [`BUF`] (screen.rs calls [`capture`]);
//! - [`step`] writes a `@@ <name>` marker and appends what is new to the file, then flushes it;
//! - the last write is the step `exit-boot-services` right before the hand-off: after it the firmware's file
//!   system is gone, so a log that ends there means the kernel (or the system) never drew on the screen;
//! - at start [`previous`] prints the last step of the boot before (it ended there or later, nothing was written);
//! - never the device key: nothing here reads it, and the loader never prints its bytes (devkey.rs).
//!
//! A file above [`MAX_FILE`] is started again (the old one deleted): a stick never fills up with logs.
use crate::{print, println};
use uefi::boot;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileInfo, FileMode, RegularFile};
use uefi::{cstr16, CStr16, Status};
use uno_efi_diag::bootlog::{parse_previous, should_rollover, CaptureBuf, ROLLOVER_NOTE};

const PATH: &CStr16 = cstr16!("\\uno\\boot.log");
const BUF_LEN: usize = 48 << 10;

static mut BUF: CaptureBuf<BUF_LEN> = CaptureBuf::new();
/// No more file writes: boot services are gone, or the volume refused once.
static mut OFF: bool = false;
static mut IN_WRITE: bool = false;

/// One byte of the loader's output (`\r` dropped: the file has plain `\n` lines).
pub fn capture(b: u8) {
    unsafe {
        (*(&raw mut BUF)).capture(b);
    }
}

fn open_root() -> Result<Directory, Status> {
    let mut fs = boot::get_image_file_system(boot::image_handle()).map_err(|e| e.status())?;
    fs.open_volume().map_err(|e| e.status())
}

fn open_log(root: &mut Directory, mode: FileMode) -> Result<RegularFile, Status> {
    let h = root.open(PATH, mode, FileAttribute::empty()).map_err(|e| e.status())?;
    h.into_regular_file().ok_or(Status::INVALID_PARAMETER)
}

fn size(f: &mut RegularFile) -> Result<u64, Status> {
    let mut info = [0u8; 512];
    Ok(f.get_info::<FileInfo>(&mut info).map_err(|e| e.status())?.file_size())
}

/// Appends `BUF[WRITTEN..LEN]` to the file and flushes it.
fn write_new() -> Result<(), Status> {
    let mut root = open_root()?;
    let mut f = open_log(&mut root, FileMode::CreateReadWrite)?;
    if should_rollover(size(&mut f)?) {
        // too big: start again (delete, create)
        f.delete().map_err(|e| e.status())?;
        f = open_log(&mut root, FileMode::CreateReadWrite)?;
        f.write(ROLLOVER_NOTE).map_err(|e| e.status())?;
    }
    f.set_position(RegularFile::END_OF_FILE).map_err(|e| e.status())?;
    let (new, lost) = unsafe {
        let b = &*(&raw const BUF);
        (b.pending(), b.lost())
    };
    if !new.is_empty() {
        f.write(new).map_err(|e| e.status())?;
    }
    if lost > 0 {
        let mut note: crate::screen::Buf<96> = crate::screen::Buf::new();
        let _ = core::fmt::Write::write_fmt(&mut note, format_args!("(boot.log: {} bytes of output did not fit and are not here)\n", lost));
        f.write(note.as_str().as_bytes()).map_err(|e| e.status())?;
    }
    f.flush().map_err(|e| e.status())?;
    unsafe {
        // the buffer starts again: what is in the file is safe
        (*(&raw mut BUF)).clear();
    }
    Ok(())
}

/// A step marker, then what is new goes to the file. Errors are said once, then the log stays in memory only.
pub fn step(name: &str) {
    println!("@@ {}", name);
    unsafe {
        if OFF || IN_WRITE {
            return;
        }
        IN_WRITE = true;
    }
    let r = write_new();
    unsafe { IN_WRITE = false };
    if let Err(s) = r {
        unsafe { OFF = true };
        println!("boot.log: not written ({:?}): the log is on the screen only", s);
    }
}

/// The last step: the file is written one more time and never again (boot services end next).
pub fn last_step(name: &str) {
    step(name);
    unsafe { OFF = true };
}

/// The boot before this one: its last step marker and the lines after it, from the end of the file.
pub fn previous() {
    let Ok(mut root) = open_root() else { return };
    let mut f = match open_log(&mut root, FileMode::Read) {
        Ok(f) => f,
        Err(Status::NOT_FOUND) => {
            println!("boot.log: none yet (the first boot of this stick with a logging loader)");
            return;
        }
        Err(s) => {
            println!("boot.log: not readable ({:?})", s);
            return;
        }
    };
    let Ok(len) = size(&mut f) else { return };
    let mut tail = [0u8; 2048];
    let from = len.saturating_sub(tail.len() as u64);
    if f.set_position(from).is_err() {
        return;
    }
    let mut n = 0;
    while n < tail.len() {
        match f.read(&mut tail[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    match parse_previous(&tail[..n]) {
        Some(prev) => {
            println!("previous boot (boot.log, {} bytes): last step '{}'{}", len, prev.name, prev.suffix());
            // up to 3 lines after the marker: an error, if the loader stopped there
            for l in prev.lines() {
                print!("  | ");
                println!("{}", l);
            }
        }
        None => println!("previous boot (boot.log, {} bytes): no step marker in its last 2 KiB", len),
    }
}
