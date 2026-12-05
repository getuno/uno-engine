// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The snapshot backend of the service VM (docs/RING_CONTRACT_1110.md §4, §5 R5).
//!
//! `uno-ring-snap save VM_ID HANDLE FILE [--wait-ms N]`
//!   waits (at most N ms, default 60000) for the manager to put VM VM_ID's snapshot HANDLE into one of
//!   the service VM's snapshot slots (`/dev/uno-snap<S>`, header operation "save"), holds that slot,
//!   writes the snapshot's `total_size` bytes (S1 header, checked: magic, size within the slot) to FILE
//!   (which must not exist) and answers the manager: written (the window goes back to the pool, the
//!   snapshot now lives in FILE) or not (it stays in memory; FILE is removed again).
//! `uno-ring-snap restore VM_ID HANDLE FILE [--wait-ms N]`
//!   the same for a RESTORE of VM VM_ID from HANDLE (operation "restore", the slot writable): fills the
//!   slot from FILE (S1 magic, its `total_size` equal to the file's length and within the slot) and
//!   answers: filled (the manager gives the window to the cell's VMM, which checks the snapshot's hashes)
//!   or not (the VM stops, RESTORE_FAILED).
//!
//! Exit 0: done and answered "ok". Exit 3: answered "not ok" (the file or the snapshot was refused).
//! Exit 2: bad arguments. Exit 1: no slot for the VM in time, or an I/O error before an answer could be
//! given (the manager then keeps waiting until the VM is destroyed).
//!
//! The slot's bytes are never formed into a Rust reference: the head is copied out with volatile reads,
//! the rest goes straight between the mapping and the file through `read(2)`/`write(2)`.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::ptr;
use std::time::{Duration, Instant};

use uno_ring::{
    snap_done_word, snap_header_check, snap_restore_len, snap_save_len, SnapHeader, S1_TOTAL_SIZE_OFF, SNAP_CHUNK,
    SNAP_HDR_LEN, SNAP_OP_RESTORE, SNAP_OP_SAVE,
};

mod sys;

const SLOTS: u32 = 8;
const USAGE: &str = "usage: uno-ring-snap save|restore VM_ID HANDLE FILE [--wait-ms N]";
/// A file goes in pieces of this many bytes (one system call each).
const PIECE: u64 = 2 << 20;

struct Fail(u8, String);

fn fail<E: std::fmt::Display>(code: u8, what: impl std::fmt::Display) -> impl FnOnce(E) -> Fail {
    move |e| Fail(code, format!("{what}: {e}"))
}

fn num(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

struct Args {
    op: u32,
    vm: u64,
    handle: u64,
    file: String,
    wait: Duration,
}

fn parse_args(a: &[String]) -> Result<Args, String> {
    let op = match a.first().map(String::as_str) {
        Some("save") => SNAP_OP_SAVE,
        Some("restore") => SNAP_OP_RESTORE,
        _ => return Err(USAGE.into()),
    };
    if a.len() != 4 && !(a.len() == 6 && a[4] == "--wait-ms") {
        return Err(USAGE.into());
    }
    let vm = num(&a[1]).ok_or(USAGE)?;
    let handle = num(&a[2]).ok_or(USAGE)?;
    let wait = Duration::from_millis(if a.len() == 6 { num(&a[5]).ok_or(USAGE)? } else { 60_000 });
    Ok(Args { op, vm, handle, file: a[3].clone(), wait })
}

/// A copy of slot `slot`'s header as the manager has it now, if it is in the contract.
fn header(dev: &mut File, slot: u32) -> io::Result<Option<SnapHeader>> {
    let mut raw = [0u8; SNAP_HDR_LEN];
    dev.read_exact(&mut raw)?;
    Ok(snap_header_check(&raw, slot))
}

/// The slot that holds what `a` asks for, held (open) from here to the end of the program. A slot is
/// opened to look at it, and so held for that moment: the manager then puts no new window there and
/// takes the next free one; a slot that is not ours is closed (let go) at once.
fn find(a: &Args) -> Result<(File, u32, SnapHeader), Fail> {
    let end = Instant::now() + a.wait;
    loop {
        for s in 0..SLOTS {
            let path = format!("/dev/uno-snap{s}");
            let mut dev = OpenOptions::new().read(true).write(true).open(&path).map_err(fail(1, &path))?;
            if let Some(h) = header(&mut dev, s).map_err(fail(1, &path))? {
                if h.op == a.op && h.vm_id == a.vm && h.handle == a.handle {
                    return Ok((dev, s, h));
                }
            }
        }
        if Instant::now() >= end {
            return Err(Fail(1, format!("no snapshot slot for vm {} handle {:#x} within {:?}", a.vm, a.handle, a.wait)));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The slot mapped: `chunks` chunks from its start, read-only for a save, writable for a restore.
struct Slot {
    base: *mut u8,
    len: usize,
}

impl Slot {
    fn map(dev: &File, chunks: u32, write: bool) -> io::Result<Slot> {
        let len = (u64::from(chunks) * SNAP_CHUNK) as usize;
        let prot = sys::PROT_READ | if write { sys::PROT_WRITE } else { 0 };
        // SAFETY: the kernel picks a fresh address range; nothing in this process aliases it.
        let p = unsafe { sys::mmap(ptr::null_mut(), len, prot, sys::MAP_SHARED, dev.as_raw_fd(), 0) };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Slot { base: p.cast(), len })
    }

    /// The first bytes of the slot (the S1 header up to `total_size`), copied out.
    fn head(&self) -> [u8; S1_TOTAL_SIZE_OFF + 8] {
        let mut h = [0u8; S1_TOTAL_SIZE_OFF + 8];
        for (i, b) in h.iter_mut().enumerate() {
            // SAFETY: i < 432 <= len (at least one chunk is mapped).
            *b = unsafe { ptr::read_volatile(self.base.add(i)) };
        }
        h
    }

    /// `total` bytes of the slot from its start to `fd` (write) or from `fd` into it (read).
    fn copy(&self, fd: i32, total: u64, to_file: bool) -> io::Result<()> {
        assert!(total <= self.len as u64, "a copy past the slot");
        let mut off = 0u64;
        while off < total {
            let n = (total - off).min(PIECE) as usize;
            // SAFETY: [off, off + n) lies inside the mapping (assert above); the kernel reads or writes it.
            let p = unsafe { self.base.add(off as usize) }.cast::<c_void>();
            // SAFETY: as above; `fd` is open for the direction used.
            let r = unsafe { if to_file { sys::write(fd, p, n) } else { sys::read(fd, p, n) } };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            if r == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("short file at {off}")));
            }
            off += r as u64;
        }
        Ok(())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `map`, not used after this.
        unsafe { sys::munmap(self.base.cast(), self.len) };
    }
}

fn answer(dev: &mut File, slot: u32, gen: u32, ok: bool) -> Result<(), Fail> {
    let w = snap_done_word(slot, gen, ok).ok_or_else(|| Fail(1, format!("no answer word for slot {slot} gen {gen}")))?;
    dev.write_all(&w.to_le_bytes()).map_err(fail(1, format!("/dev/uno-snap{slot}: answer")))
}

fn run(a: Args) -> Result<(), Fail> {
    let t0 = Instant::now();
    let (mut dev, s, h) = find(&a)?;
    let save = a.op == SNAP_OP_SAVE;
    let what = if save { "save" } else { "restore" };
    let slot = Slot::map(&dev, h.chunks, !save).map_err(fail(1, format!("/dev/uno-snap{s}: mmap")))?;
    // what goes to or comes from the file: checked, then the copy; refused = the answer "not ok"
    let mut created = false;
    let r: Result<u64, String> = if save {
        match snap_save_len(&slot.head(), h.chunks) {
            None => Err("the slot holds no S1 snapshot that fits it".into()),
            Some(total) => match OpenOptions::new().write(true).create_new(true).open(&a.file) {
                Err(e) => Err(format!("{}: {e}", a.file)),
                Ok(f) => {
                    created = true;
                    slot.copy(f.as_raw_fd(), total, true)
                        .and_then(|()| f.sync_all())
                        .map(|()| total)
                        .map_err(|e| format!("{}: {e}", a.file))
                }
            },
        }
    } else {
        let mut head = [0u8; S1_TOTAL_SIZE_OFF + 8];
        match File::open(&a.file).and_then(|mut f| {
            let len = f.metadata()?.len();
            f.read_exact(&mut head)?;
            Ok((f, len))
        }) {
            Err(e) => Err(format!("{}: {e}", a.file)),
            Ok((f, len)) => match snap_restore_len(&head, len, h.chunks) {
                None => Err(format!("{}: {len} bytes, not an S1 snapshot of that size that fits {} chunks", a.file, h.chunks)),
                Some(total) => {
                    // from the file's start again: the head read above moved the offset
                    // SAFETY: lseek on an open descriptor.
                    let at = unsafe { sys::lseek(f.as_raw_fd(), 0, 0) };
                    if at != 0 {
                        Err(format!("{}: lseek: {}", a.file, io::Error::last_os_error()))
                    } else {
                        slot.copy(f.as_raw_fd(), total, false).map(|()| total).map_err(|e| format!("{}: {e}", a.file))
                    }
                }
            },
        }
    };
    // the same generation after the copy: the manager did not take the window in between (if it had,
    // the answer would be refused anyway; the check names it)
    let r = match (r, header(&mut dev, s)) {
        (Ok(t), Ok(Some(h2))) if h2 == h => Ok(t),
        (Ok(_), _) => Err(format!("slot {s} changed during the copy (generation {})", h.gen)),
        (e, _) => e,
    };
    // F-SINK (gap 8.1): a save that is not answered "ok" leaves no file behind. If the slot changed
    // during the copy, part of what went to the file may be the manager's sink, which holds whatever
    // late I/O of any backend put there (other VMs' disk blocks): it must not outlive this program.
    if created && r.is_err() {
        let _ = std::fs::remove_file(&a.file);
    }
    drop(slot);
    let ok = r.is_ok();
    answer(&mut dev, s, h.gen, ok)?;
    let ms = t0.elapsed().as_millis();
    match r {
        Ok(total) => {
            println!(
                "UCTL|INFO: uno-ring-snap: {what} of vm {} handle {:#x} in slot {s} (generation {}, {} chunks): {total} bytes \
                 {} {} in {ms} ms (emulator), answered ok",
                h.vm_id,
                h.handle,
                h.gen,
                h.chunks,
                if save { "to" } else { "from" },
                a.file
            );
            Ok(())
        }
        Err(m) => Err(Fail(3, format!("{what} of vm {} handle {:#x} in slot {s}: {m}; answered not ok", h.vm_id, h.handle))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args).map_err(|m| Fail(2, m)).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        // 3: the file or the snapshot refused, and said so to the manager: what the program is for, not a failure
        Err(Fail(3, msg)) => {
            println!("UCTL|INFO: uno-ring-snap: refused: {msg}");
            ExitCode::from(3)
        }
        Err(Fail(code, msg)) => {
            eprintln!("UCTL|FAIL: uno-ring-snap: {msg}");
            ExitCode::from(code)
        }
    }
}
