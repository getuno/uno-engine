// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Gap 8.1, finding F-SINK (write-up in the 8.1 report): the service VM's "sink" — one zeroed 2 MiB
//! frame mapped RW on BOTH halves of every ring window without a VM (docs/UNO_CTL_DRIVER.md, the
//! RING_HOLD paragraph) — was said never to carry a `UNORING1` header. It can: a disk read the backend
//! started before DESTROY lands after it, at window offset 2 MiB + x = sink offset x, i.e. on the
//! header page and the queues of every sunk window. The bytes are the guest's own disk blocks.
//!
//! These tests play the attack on the library and prove that it fails since the fix: whether a window
//! is a VM's is said by the ring board (page 4 of the uno-ctl device, read-only for the service VM,
//! written only by the manager: the window's attach generation, 0 while it has no VM), never by the
//! window. A backend whose window was destroyed does not come back to life on a forged header and
//! starts none of the guest's forged requests; no backend attaches to a sunk window, whatever its
//! bytes; a window given again is not served by the old backend; and a write in flight at DESTROY
//! takes its data from the backend's copy, not from the sink. Run: `cargo test --test sink_alias` in
//! manager/fuzz. (Until the fix the first test asserted the bad behaviour.)

use uno_ring::*;
use uno_ring_blk::{Io, IoOp, Server, Stop, Window};

/// A ring window that is either the VM's frames, or (after DESTROY) the shared sink: 2 MiB mapped on
/// both halves, so window offset `o` is sink offset `o % 2 MiB`. `board`: the window's word on the
/// ring board, which the manager clears before it puts the sink there and sets after it maps a VM's
/// frames.
struct SvmWindow {
    vm: Vec<u8>,
    sink: Vec<u8>,
    sunk: bool,
    board: u32,
}

const HALF: u64 = 2 << 20;
const W: u32 = 7;
const GEN: u32 = 41;

impl SvmWindow {
    fn new(vm_id: u64, inc: u64) -> Self {
        let mut w = SvmWindow { vm: vec![0; WINDOW as usize], sink: vec![0; HALF as usize], sunk: false, board: GEN };
        w.write(0, &header(KIND_DISK, 3, W, vm_id, inc));
        w
    }
    fn at(&self, off: u64) -> (&Vec<u8>, usize) {
        if self.sunk { (&self.sink, (off % HALF) as usize) } else { (&self.vm, off as usize) }
    }
    /// DESTROY as the manager does it: the board word first, then the sink in place of the frames.
    fn destroy(&mut self) {
        self.board = 0;
        self.sunk = true;
    }
}

impl Window for SvmWindow {
    fn read(&self, off: u64, buf: &mut [u8]) {
        let (m, o) = self.at(off);
        buf.copy_from_slice(&m[o..o + buf.len()]);
    }
    fn write(&mut self, off: u64, buf: &[u8]) {
        let o = if self.sunk { (off % HALF) as usize } else { off as usize };
        let m = if self.sunk { &mut self.sink } else { &mut self.vm };
        m[o..o + buf.len()].copy_from_slice(buf);
    }
    fn fence_acquire(&self) {}
    fn fence_release(&self) {}
    fn board(&self) -> u32 {
        self.board
    }
}

#[derive(Default)]
struct Engine(Vec<(u32, IoOp)>);

impl Io for Engine {
    fn start(&mut self, tag: u32, op: IoOp) -> bool {
        self.0.push((tag, op));
        true
    }
}

fn req(code: u32, offset: u64, block: u64, count: u16, id: u32) -> [u8; BLK_REQ_SIZE] {
    let mut r = [0u8; BLK_REQ_SIZE];
    r[0..4].copy_from_slice(&code.to_le_bytes());
    r[8..16].copy_from_slice(&offset.to_le_bytes());
    r[16..24].copy_from_slice(&block.to_le_bytes());
    r[24..26].copy_from_slice(&count.to_le_bytes());
    r[28..32].copy_from_slice(&id.to_le_bytes());
    r
}

/// The guest's disk: blocks 0..32 hold an image of a window's first 128 KiB — the header of its own
/// window (the guest knows or guesses window, vm_id, incarnation) and a request queue with one request
/// after the backend's head: "write block 100 from data offset 0".
fn forged_disk(vm_id: u64, inc: u64) -> Vec<u8> {
    let mut disk = vec![0u8; 256 * BLOCK as usize];
    disk[0..HDR_SIZE].copy_from_slice(&header(KIND_DISK, 3, W, vm_id, inc));
    let q = BLK_REQ_Q_OFF as usize;
    // the backend has taken one request (the read below): its head is 1, so the forged one is at place 1
    disk[q + 4..q + 8].copy_from_slice(&2u32.to_le_bytes()); // req.tail = 2
    let e = blk_req_offset(1) as usize;
    disk[e..e + BLK_REQ_SIZE].copy_from_slice(&req(BLK_REQ_WRITE, 0, 100, 1, 77));
    disk
}

/// Before DESTROY: the VMM queued "read blocks 0..32 to data offset 1 MiB" (window offset 2 MiB); the
/// backend started it. DESTROY: the board word goes, the sink comes; the read is still in flight in
/// io_uring. The kernel finishes it: 128 KiB of the guest's disk into window offset 2 MiB = sink 0.
fn late_read_into_the_sink(win: &mut SvmWindow, s: &mut Server, io: &mut Engine, disk: &[u8]) {
    win.write(blk_req_offset(0), &req(BLK_REQ_READ, 1 << 20, 0, 32, 1));
    win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, 1);
    s.serve(win, io);
    let (tag, op) = io.0.pop().unwrap();
    assert_eq!(op, IoOp::Read { disk: 0, win: 2 << 20, len: 32 * BLOCK as u32 });
    win.destroy();
    if let IoOp::Read { disk: d, win: w, len } = op {
        let bytes = disk[d as usize..d as usize + len as usize].to_vec();
        win.write(w, &bytes);
    }
    s.complete(io, tag, 32 * BLOCK as i32);
}

#[test]
fn a_late_read_into_the_sink_does_not_revive_a_destroyed_window() {
    let (vm_id, inc) = (500, 9);
    let mut win = SvmWindow::new(vm_id, inc);
    let disk = forged_disk(vm_id, inc);
    let mut s = Server::attach(&win, W, 256, false, 8).unwrap();
    let mut io = Engine::default();
    late_read_into_the_sink(&mut win, &mut s, &mut io, &disk);

    // The sink now holds a header that names the VM again and the guest's queue (the attack's bytes
    // are in place: what the old test showed) ...
    assert_eq!(uno_ring_blk::owner(&win, W), Some((vm_id, inc)), "the forged header is in the sink");
    // ... but the backend does not believe it: the board says the window has no VM.
    assert!(!s.still_there(&win), "a forged header revives the window");
    let pass = s.serve(&mut win, &mut io);
    assert_eq!(pass.stop, Some(Stop::Gone));
    assert!(io.0.is_empty(), "the guest's forged request was started: {:?}", io.0);
}

/// A backend started (or restarted) on the sunk window — e.g. for the next VM the guest expects there —
/// finds a perfect header for that VM in the sink, and still refuses the window.
#[test]
fn no_backend_attaches_to_a_sunk_window_whatever_its_bytes() {
    let (vm_id, inc) = (500, 9);
    let mut win = SvmWindow::new(vm_id, inc);
    let mut s = Server::attach(&win, W, 256, false, 8).unwrap();
    let mut io = Engine::default();
    // the guest's disk names the next incarnation it expects in this window
    late_read_into_the_sink(&mut win, &mut s, &mut io, &forged_disk(vm_id, inc + 1));
    assert_eq!(uno_ring_blk::owner(&win, W), Some((vm_id, inc + 1)));
    assert!(Server::attach(&win, W, 256, false, 8).is_none(), "a backend attached to the sink");
    assert!(uno_ring_blk::net::NetServer::attach(&win, W, uno_ring_blk::net::Guest { mac: [2; 6], ip4: [10; 4] })
        .is_none());
}

/// The window is given again (after the old backend let it go, RING_FREE): new frames, a new header, a
/// new generation on the board. Had the old backend survived, it would not serve the new VM's window
/// even if the header bytes were the same as its own; the new backend serves it.
#[test]
fn a_window_given_again_is_not_the_old_backends() {
    let (vm_id, inc) = (500, 9);
    let mut win = SvmWindow::new(vm_id, inc);
    let old = Server::attach(&win, W, 256, false, 8).unwrap();
    win.destroy();
    // CREATE of the same VM id and incarnation bytes (the worst case): the manager maps zeroed frames,
    // writes the header, then the board word, a generation it never gave before
    win.vm.fill(0);
    win.sunk = false;
    win.write(0, &header(KIND_DISK, 3, W, vm_id, inc));
    win.board = ring_gen_next(GEN);
    assert!(!old.still_there(&win), "the old backend serves the window given again");
    let new = Server::attach(&win, W, 256, false, 8).unwrap();
    assert!(new.still_there(&win) && new.gen() != old.gen());
}

/// A write in flight at DESTROY whose kernel copy happens late reads the backend's private copy, taken
/// when the request was taken, not the sink (which holds whatever other backends' late reads left
/// there — other VMs' disk blocks): no sink byte reaches the disk file.
#[test]
fn a_late_write_takes_no_sink_bytes() {
    let mut win = SvmWindow::new(500, 9);
    let mut s = Server::attach(&win, W, 256, false, 8).unwrap();
    let mut io = Engine::default();
    let mine = vec![0x5a; BLOCK as usize];
    win.write(DATA_OFF, &mine);
    win.write(blk_req_offset(0), &req(BLK_REQ_WRITE, 0, 100, 1, 1));
    win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, 1);
    s.serve(&mut win, &mut io);
    let (_, op) = io.0.pop().unwrap();
    assert_eq!(op, IoOp::Write { disk: 100 * BLOCK, win: DATA_OFF, len: BLOCK as u32 });
    win.destroy();
    // another VM's late read put its disk blocks where this write's data was (sink offset 1 MiB)
    win.write(DATA_OFF, &[0xee; BLOCK as usize]);
    // the kernel carries the write out now: from the copy
    let IoOp::Write { win: w, len, .. } = op else { unreachable!() };
    let at = (w - DATA_OFF) as usize;
    assert_eq!(&s.write_copy()[at..at + len as usize], &mine[..]);
}
