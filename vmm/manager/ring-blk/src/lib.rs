// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The disk backend of a VM in the service VM (docs/RING_CONTRACT_1110.md §4, §5 R3): it serves the
//! sDDF block queues in the VM's ring window from a file, many requests at once.
//!
//! Everything here is safe Rust over two small traits, so it runs on a host against a `Vec<u8>`
//! window and a fake I/O engine (the tests below): [`Window`] is the shared memory, [`Io`] the
//! engine that moves bytes between the disk file and the window (io_uring in `main.rs`). The only
//! `unsafe` of the program is in `main.rs`: the mmap'd window and the io_uring rings.
//!
//! The VMM of the cell (the sDDF client) is hostile. The server keeps its own copies of the two
//! indices it alone writes (`req.head`, `resp.tail`), reads only `req.tail`, `resp.head` and the
//! VMM's `plugged` word from the window, copies a request entry out once and acts only on what
//! `uno_ring::blk_check` returns for that copy. How many requests it takes, where a short transfer
//! continues and when the disk counts as quiesced are the pure functions `blk_take`, `blk_io` and
//! `blk_quiesced` of `uno-ring` (Kani). A tail or head that cannot be right stops serving the
//! window for good.
//!
//! Requests run in parallel up to `depth` and are answered in the order they finish, each with the
//! id of its request. A barrier waits for everything before it and holds back everything after it.
//!
//! The fence on pause (B1 §3.2 item 6): when the VMM has set `plugged`, the queue is empty and
//! nothing is owed, the pass reports [`Fence::Quiesced`]; from then on nothing is taken until the
//! VMM clears `plugged` ([`Fence::Unplugged`]).
//!
//! Gap 8.1, finding F-SINK: nothing in the window says it is still the VM's. After DESTROY the
//! service VM sees the manager's shared sink there, and the sink takes late writes (a disk read
//! started before DESTROY lands after it), so its header and queues may be the guest's own disk
//! blocks. The server serves only while the ring board (`Window::board`, written by the manager
//! outside every window) has the generation it attached under (`uno_ring::ring_live`), looked at
//! after it copied a request out and before it acts on it. A write's data is copied out of the
//! window in the same step (into [`Server::write_copy`]) and goes to the disk from that copy, so no
//! byte of the sink ever reaches the disk file, however late the kernel carries out the write. A
//! write whose data overlaps that of a write still in flight waits in the queue until it is done, so
//! the copy is never overwritten under the kernel.
#![forbid(unsafe_code)]

pub mod net;

use std::collections::VecDeque;

use uno_ring::{
    blk_check, blk_io, blk_quiesced, blk_refuse_status, blk_req_offset, blk_resp, blk_resp_offset, blk_resp_room,
    blk_take, header_check, ring_live, ring_owner, storage_info, BlkHostile, BlkIo, BlkOp, BLK_QUEUE_CAP, BLK_Q_HEAD,
    BLK_Q_TAIL, BLK_REQ_Q_OFF, BLK_REQ_SIZE, BLK_RESP_ERR_IO, BLK_RESP_OK, BLK_RESP_Q_OFF, BLK_RESP_SIZE, BLOCK,
    DATA_OFF, DATA_SIZE, HDR_IN_FLIGHT, HDR_PLUGGED, HDR_SIZE, INFO_OFF, INFO_READY, KIND_DISK,
};

/// The shared ring window (`uno_ring::WINDOW` bytes). Offsets are bytes from its start; an
/// implementation asserts that every access lies inside the window. The other side may change
/// any byte at any time, so callers copy what they need once and never re-read it.
pub trait Window {
    fn read(&self, off: u64, buf: &mut [u8]);
    fn write(&mut self, off: u64, buf: &[u8]);
    /// One aligned 4-byte load (`off % 4 == 0`): a queue index the other side stores as a u32 must
    /// not be read torn, or a half-old, half-new value looks like a hostile index.
    fn load_u32(&self, off: u64) -> u32 {
        let mut b = [0u8; 4];
        self.read(off, &mut b);
        u32::from_le_bytes(b)
    }
    /// One aligned 4-byte store, for the same reason on the VMM's side.
    fn store_u32(&mut self, off: u64, v: u32) {
        self.write(off, &v.to_le_bytes());
    }
    /// R4: one aligned 2-byte load (`off % 2 == 0`): the sDDF net queues' indices are u16 words, each
    /// written by one side only, next to the other side's.
    fn load_u16(&self, off: u64) -> u16 {
        let mut b = [0u8; 2];
        self.read(off, &mut b);
        u16::from_le_bytes(b)
    }
    /// R4: one aligned 2-byte store (never touching the other side's neighbouring index).
    fn store_u16(&mut self, off: u64, v: u16) {
        self.write(off, &v.to_le_bytes());
    }
    /// Later reads see what the other side wrote before the value just read.
    fn fence_acquire(&self);
    /// What was written before is visible to the other side before what is written after.
    fn fence_release(&self);
    /// R4: what was written before is visible to the other side before anything after is read (a
    /// store-load fence: an index published, then the other side's "signal me" word read).
    fn fence_full(&self) {
        self.fence_release();
    }
    /// F-SINK: this window's word on the ring board (`uno_ring::ring_board_offset`), one aligned
    /// load from the board page of the uno-ctl device, never from the window: the manager's attach
    /// generation, 0 while the window has no VM. Callers put `fence_acquire` between the window
    /// accesses it vouches for and this load.
    fn board(&self) -> u32;
}

/// One disk operation. `disk` is a byte offset in the disk file, `win` a byte offset in the window;
/// both ranges were checked (`blk_check`, then `blk_io` for the rest of a short transfer): the
/// window range lies inside its data area, the disk range inside the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoOp {
    /// Disk bytes `disk..disk + len` into the window at `win`.
    Read { disk: u64, win: u64, len: u32 },
    /// The window range `win..win + len` to disk bytes `disk..disk + len`, taken from the server's
    /// private copy of it ([`Server::write_copy`], byte `win - DATA_OFF` on), never from the window:
    /// the copy was made while the window was still the VM's (F-SINK).
    Write { disk: u64, win: u64, len: u32 },
    /// `fdatasync` of the disk file.
    Flush,
}

/// The engine that carries out [`IoOp`]s asynchronously; every started operation comes back once to
/// [`Server::complete`] with its tag and the kernel's result (bytes moved, or a negative errno).
pub trait Io {
    /// Queue `op` with `tag`. `false`: it could not be queued (the request is answered with an I/O error).
    fn start(&mut self, tag: u32, op: IoOp) -> bool;
}

/// The most requests in flight at once: libvmm's virtio-blk keeps 128 sDDF ids
/// (`SDDF_MAX_QUEUE_CAPACITY`), so more would never be used.
pub const MAX_DEPTH: u32 = 128;
/// Requests looked at in one pass at most; the rest in the next one (a VMM queueing junk without end
/// cannot keep a pass going).
const PASS_MAX: u32 = BLK_QUEUE_CAP;

/// Requests handled since start (every request gets exactly one response).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub served: u64,
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub barriers: u64,
    /// Refused by `blk_check` (bad code, empty, data or block range, write to a read-only disk).
    pub refused: u64,
    /// Accepted reads, writes and flushes whose disk operation failed (answered `BLK_RESP_ERR_IO`;
    /// they are also counted in `reads`/`writes`/`flushes`).
    pub io_errors: u64,
    /// Short transfers continued.
    pub short: u64,
    /// The most requests in flight at once.
    pub max_in_flight: u32,
    /// Times the disk quiesced on a plug.
    pub quiesces: u64,
    /// Responses written into the response queue (every request taken gets exactly one).
    pub answered: u64,
    /// Requests answered while one taken before them was still in flight (their I/O finished out
    /// of order).
    pub out_of_order: u64,
}

/// Why the server stopped serving the window (for good).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// `req.tail` behind `req.head` or more than the capacity ahead of it.
    HostileReqTail(u32),
    /// `resp.head` claims more consumed responses than were written.
    HostileRespHead(u32),
    /// The window was taken away: the ring board no longer has the generation the server attached
    /// under (the service VM sees the manager's shared sink there now, whatever bytes it holds), or
    /// the header no longer names the VM the server started for.
    Gone,
}

/// A change of the fence on pause, as one pass saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fence {
    /// The VMM plugged and the disk is still: nothing queued, nothing owed. `drained`: requests the
    /// backend still finished after it first saw the plug (in flight or queued at that moment).
    Quiesced { drained: u32 },
    /// The VMM cleared its plug after a quiesce: requests are taken again.
    Unplugged,
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pass {
    /// Responses written (> 0: ring the VMM's doorbell).
    pub responses: u32,
    pub stop: Option<Stop>,
    pub fence: Option<Fence>,
    /// The pass left work it could do now (its request budget ran out): serve again without waiting.
    pub more: bool,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Read,
    Write,
    Flush,
}

/// A request in flight: the I/O of request `id`, `done` of `len` bytes moved.
#[derive(Clone, Copy, Debug)]
struct Slot {
    id: u32,
    kind: Kind,
    disk: u64,
    win: u64,
    len: u32,
    done: u32,
    count: u16,
    /// The order requests were taken in.
    seq: u64,
}

impl Slot {
    /// The (rest of the) operation, from `done` on.
    fn op(&self) -> IoOp {
        let (disk, win, len) = (self.disk + u64::from(self.done), self.win + u64::from(self.done), self.len - self.done);
        match self.kind {
            Kind::Read => IoOp::Read { disk, win, len },
            Kind::Write => IoOp::Write { disk, win, len },
            Kind::Flush => IoOp::Flush,
        }
    }
}

/// The server's state for one window.
pub struct Server {
    window: u32,
    /// `(vm_id, incarnation)` from the header at start.
    vm: (u64, u64),
    /// F-SINK: the window's attach generation on the ring board at start.
    gen: u32,
    /// F-SINK: the private copy of the data area that writes go to the disk from (`DATA_SIZE`
    /// bytes, byte `i` = window offset `DATA_OFF + i`): filled from the window when a write is taken.
    copy: Vec<u8>,
    blocks: u64,
    read_only: bool,
    depth: u32,
    req_head: u32,
    resp_tail: u32,
    /// Requests in flight, by tag; `free` the tags not in use.
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    /// Finished requests whose responses are not written yet (no room in the response queue).
    answers: VecDeque<[u8; BLK_RESP_SIZE]>,
    /// The fence: the plug was seen (requests owed or queued then: `at_plug`), and the disk quiesced.
    plug_seen: bool,
    at_plug: u32,
    quiesced: bool,
    /// The next request's `Slot::seq`.
    next_seq: u64,
    /// Set by the first hostile index or by the header going: from then on `serve` does nothing.
    stopped: Option<Stop>,
    counters: Counters,
}

impl Server {
    /// The server of disk window `window` (`blocks` blocks), if the ring board has the window as a
    /// VM's (a non-zero generation, the same before and after the copies taken here) and its header
    /// is that of a disk window with this number, keeping up to `depth` requests in flight
    /// (1..=`MAX_DEPTH`). It serves only while the board keeps that generation and the header names
    /// the same VM. A window with no VM (the sink) is never attached to, whatever its bytes.
    ///
    /// It continues from the indices this side last left in the window: zero in a new window (its
    /// frames are handed out zeroed); after a restart of the backend, where it stopped. They are read
    /// once; from then on the server trusts only its own copies.
    pub fn attach<W: Window>(win: &W, window: u32, blocks: u64, read_only: bool, depth: u32) -> Option<Self> {
        let before = win.board();
        win.fence_acquire();
        let mut h = [0u8; HDR_SIZE];
        win.read(0, &mut h);
        let req_head = win.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD);
        let resp_tail = win.load_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL);
        win.fence_acquire();
        let o = ring_owner(&h, KIND_DISK, window, before, win.board())?;
        let depth = depth.clamp(1, MAX_DEPTH);
        Some(Server {
            window,
            vm: (o.vm_id, o.incarnation),
            gen: o.gen,
            copy: vec![0; DATA_SIZE as usize],
            blocks,
            read_only,
            depth,
            req_head,
            resp_tail,
            slots: vec![None; depth as usize],
            free: (0..depth).rev().collect(),
            answers: VecDeque::new(),
            plug_seen: false,
            at_plug: 0,
            quiesced: false,
            next_seq: 0,
            stopped: None,
            counters: Counters::default(),
        })
    }

    /// `(vm_id, incarnation)` of the VM this server serves.
    pub fn vm(&self) -> (u64, u64) {
        self.vm
    }

    /// The window's attach generation on the ring board when the server attached.
    pub fn gen(&self) -> u32 {
        self.gen
    }

    /// The window is still this server's: the ring board has its generation (F-SINK: nothing in the
    /// window can say so) and the header still names its VM (the manager's header; the VMM does not
    /// write it).
    pub fn still_there<W: Window>(&self, win: &W) -> bool {
        let header = owner(win, self.window);
        win.fence_acquire();
        ring_live(self.gen, win.board()) && header == Some(self.vm)
    }

    /// The private copy writes go to the disk from (`DATA_SIZE` bytes; [`IoOp::Write`] range
    /// `win..win + len` is bytes `win - DATA_OFF..` of it). Its heap buffer never moves: the I/O
    /// engine may hand its address to the kernel for the time of the write.
    pub fn write_copy(&self) -> &[u8] {
        &self.copy
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Requests in flight now (their I/O not finished).
    pub fn in_flight(&self) -> u32 {
        self.depth - self.free.len() as u32
    }

    /// Requests taken and not answered yet: in flight, or finished with the response not written.
    fn owed(&self) -> u32 {
        self.in_flight() + self.answers.len() as u32
    }

    /// Responses written that the VMM has not consumed yet (while plugged: requests of the guest
    /// still in flight for it, answered after the unplug).
    pub fn unconsumed<W: Window>(&self, win: &W) -> u32 {
        self.resp_tail.wrapping_sub(win.load_u32(BLK_RESP_Q_OFF + BLK_Q_HEAD)).min(BLK_QUEUE_CAP)
    }

    /// The fence holds: the VMM plugged and the disk quiesced.
    pub fn quiesced(&self) -> bool {
        self.quiesced
    }

    /// What stopped this window, if anything.
    pub fn stopped(&self) -> Option<Stop> {
        self.stopped
    }

    /// Write the responses of finished requests, then take new requests as far as the depth and the
    /// response queue allow and start their I/O.
    pub fn serve<W: Window, I: Io>(&mut self, win: &mut W, io: &mut I) -> Pass {
        let mut pass = Pass::default();
        if self.stopped.is_some() {
            return pass;
        }
        if !self.still_there(win) {
            pass.stop = self.stop(Stop::Gone);
            return pass;
        }
        let mut budget = PASS_MAX;
        loop {
            let tail = win.load_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL);
            let resp_head = win.load_u32(BLK_RESP_Q_OFF + BLK_Q_HEAD);
            let plugged = win.load_u32(HDR_PLUGGED);
            // the entries behind `tail` and the consumption of the responses behind `resp_head`
            win.fence_acquire();
            let Some(room) = blk_resp_room(resp_head, self.resp_tail) else {
                pass.stop = self.stop(Stop::HostileRespHead(resp_head));
                break;
            };
            pass.responses += self.deliver(win, room);
            if plugged == 0 {
                if self.quiesced {
                    pass.fence = Some(Fence::Unplugged);
                }
                self.plug_seen = false;
                self.quiesced = false;
            } else if !self.plug_seen {
                self.plug_seen = true;
                self.at_plug = self.owed().saturating_add(tail.wrapping_sub(self.req_head).min(BLK_QUEUE_CAP));
            }
            if self.quiesced {
                break; // plugged and still: nothing is taken until the VMM unplugs
            }
            let n = match blk_take(self.req_head, tail, resp_head, self.resp_tail, self.owed(), self.depth) {
                Ok(n) => n,
                Err(BlkHostile::ReqTail(t)) => {
                    pass.stop = self.stop(Stop::HostileReqTail(t));
                    break;
                }
                Err(BlkHostile::RespHead(h)) => {
                    pass.stop = self.stop(Stop::HostileRespHead(h));
                    break;
                }
            };
            if n == 0 {
                if blk_quiesced(plugged, self.req_head, tail, self.owed()) {
                    self.quiesced = true;
                    self.counters.quiesces += 1;
                    pass.fence = Some(Fence::Quiesced { drained: self.at_plug });
                }
                break;
            }
            if budget == 0 {
                pass.more = true;
                break;
            }
            let (mut barrier, mut gone) = (false, false);
            for _ in 0..n.min(budget) {
                let mut raw = [0u8; BLK_REQ_SIZE];
                win.read(blk_req_offset(self.req_head % BLK_QUEUE_CAP), &mut raw);
                let (id, verdict) = blk_check(&raw, self.blocks, self.read_only);
                // a barrier waits in the queue until everything before it has finished (it is
                // looked at again then: only the copy taken when it is consumed counts)
                if verdict == Ok(BlkOp::Barrier) && self.in_flight() > 0 {
                    barrier = true;
                    break;
                }
                // F-SINK: a write's data is copied out now, with its entry; the disk gets the copy. Not
                // over the copy of a write still in flight: that one waits in the queue until they are
                // done (the copy below may turn out to be the sink's, and the kernel may not have
                // carried out the earlier write yet)
                if let Ok(BlkOp::Write { count, data, .. }) = verdict {
                    let len = usize::from(count) * BLOCK as usize;
                    if self.copy_in_use(data, len as u64) {
                        barrier = true;
                        break;
                    }
                    let at = (data - DATA_OFF) as usize; // blk_check: DATA_OFF <= data, the range in the area
                    win.read(data, &mut self.copy[at..at + len]);
                }
                // the entry and the data were the VM's only if the window is still its now (after
                // DESTROY they may be the sink's: another backend's late I/O, the guest's disk blocks)
                win.fence_acquire();
                if !ring_live(self.gen, win.board()) {
                    gone = true;
                    break;
                }
                self.req_head = self.req_head.wrapping_add(1);
                win.store_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD, self.req_head);
                self.take(io, id, verdict);
                budget -= 1;
            }
            if gone {
                pass.stop = self.stop(Stop::Gone);
                break;
            }
            if barrier {
                break;
            }
        }
        win.store_u32(HDR_IN_FLIGHT, self.owed());
        pass
    }

    /// The I/O of request `tag` finished with the kernel's result `res`: answer it, or continue a
    /// short transfer. Unknown tags (never given out) are ignored.
    pub fn complete<I: Io>(&mut self, io: &mut I, tag: u32, res: i32) {
        // a plain pattern, not `.and_then(|s| s.as_mut())`: Aeneas cannot extract a closure returning a
        // mutable borrow (formal/aeneas/README.md, ring-blk)
        let Some(Some(slot)) = self.slots.get_mut(tag as usize) else {
            return;
        };
        let status = match slot.kind {
            Kind::Flush => {
                if res == 0 {
                    Some(BLK_RESP_OK)
                } else {
                    None
                }
            }
            Kind::Read | Kind::Write => match blk_io(slot.len, slot.done, res) {
                BlkIo::Done => Some(BLK_RESP_OK),
                BlkIo::More { done } => {
                    slot.done = done;
                    self.counters.short += 1;
                    let op = slot.op();
                    if io.start(tag, op) {
                        return;
                    }
                    None
                }
                BlkIo::Failed => None,
            },
        };
        let (id, count, seq) = (slot.id, slot.count, slot.seq);
        self.slots[tag as usize] = None;
        if self.older_in_flight(seq) {
            self.counters.out_of_order += 1;
        }
        self.free.push(tag);
        let r = match status {
            Some(ok) => blk_resp(id, ok, count),
            None => {
                self.counters.io_errors += 1;
                blk_resp(id, BLK_RESP_ERR_IO, 0)
            }
        };
        self.answers.push_back(r);
    }

    /// A request taken before the one numbered `seq` is still in flight. A method of its own, like
    /// `copy_in_use`: Aeneas cannot translate this iterator chain inside the generic `complete`
    /// (formal/aeneas/README.md, ring-blk).
    fn older_in_flight(&self, seq: u64) -> bool {
        self.slots.iter().flatten().any(|s| s.seq < seq)
    }

    /// A write in flight goes to the disk from bytes of the copy within window range
    /// `win..win + len`.
    fn copy_in_use(&self, win: u64, len: u64) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|s| matches!(s.kind, Kind::Write) && s.win < win + len && win < s.win + u64::from(s.len))
    }

    fn stop(&mut self, why: Stop) -> Option<Stop> {
        self.stopped = Some(why);
        Some(why)
    }

    /// Write up to `room` finished responses into the response queue.
    fn deliver<W: Window>(&mut self, win: &mut W, room: u32) -> u32 {
        let mut n = 0;
        while n < room {
            let Some(r) = self.answers.pop_front() else { break };
            win.write(blk_resp_offset(self.resp_tail), &r);
            win.fence_release();
            self.resp_tail = self.resp_tail.wrapping_add(1);
            win.store_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL, self.resp_tail);
            self.counters.answered += 1;
            n += 1;
        }
        n
    }

    /// One request taken from the queue (its entry already copied and checked): refused and barrier
    /// requests are answered now, the others start their I/O.
    fn take<I: Io>(&mut self, io: &mut I, id: u32, verdict: Result<BlkOp, uno_ring::BlkRefuse>) {
        self.counters.served += 1;
        let op = match verdict {
            Ok(op) => op,
            Err(why) => {
                self.counters.refused += 1;
                self.answers.push_back(blk_resp(id, blk_refuse_status(why), 0));
                return;
            }
        };
        let slot = match op {
            BlkOp::Read { block, count, data } | BlkOp::Write { block, count, data } => {
                let write = matches!(op, BlkOp::Write { .. });
                if write {
                    self.counters.writes += 1;
                } else {
                    self.counters.reads += 1;
                }
                let len = u32::from(count) * BLOCK as u32; // <= DATA_SIZE (blk_check)
                Slot { id, kind: if write { Kind::Write } else { Kind::Read }, disk: block * BLOCK, win: data, len, done: 0, count, seq: 0 }
            }
            BlkOp::Flush => {
                self.counters.flushes += 1;
                Slot { id, kind: Kind::Flush, disk: 0, win: 0, len: 0, done: 0, count: 0, seq: 0 }
            }
            // everything before it has finished (serve holds it back until then)
            BlkOp::Barrier => {
                self.counters.barriers += 1;
                self.answers.push_back(blk_resp(id, BLK_RESP_OK, 0));
                return;
            }
        };
        let slot = Slot { seq: self.next_seq, ..slot };
        self.next_seq += 1;
        // blk_take never lets more than `depth` be owed, so a tag is free
        let Some(tag) = self.free.pop() else {
            self.counters.io_errors += 1;
            self.answers.push_back(blk_resp(id, BLK_RESP_ERR_IO, 0));
            return;
        };
        self.slots[tag as usize] = Some(slot);
        if !io.start(tag, slot.op()) {
            self.slots[tag as usize] = None;
            self.free.push(tag);
            self.counters.io_errors += 1;
            self.answers.push_back(blk_resp(id, BLK_RESP_ERR_IO, 0));
            return;
        }
        let f = self.in_flight();
        self.counters.max_in_flight = self.counters.max_in_flight.max(f);
    }
}

/// `(vm_id, incarnation)` of the disk window `window`, from a copy of its header; `None` when the
/// header is not that of a disk window with this number. Not proof that the window is a VM's: a
/// window with no VM shows the sink, whose bytes may be anything (F-SINK; the ring board says it).
pub fn owner<W: Window>(win: &W, window: u32) -> Option<(u64, u64)> {
    let mut h = [0u8; HDR_SIZE];
    win.read(0, &mut h);
    header_check(&h, KIND_DISK, window)
}

/// The serial number the VM's disk reports.
pub fn serial(window: u32) -> String {
    format!("uno-ring-{window}")
}

/// Fill `blk_storage_info` for the VMM, `ready` last: the VMM reads it once at its start, which
/// comes after this (the controller resumes the VM only when the backend said it is ready).
pub fn publish_info<W: Window>(win: &mut W, window: u32, read_only: bool, blocks: u64, depth: u32) {
    let depth = depth.clamp(1, MAX_DEPTH) as u16;
    win.write(INFO_OFF, &storage_info(serial(window).as_bytes(), read_only, blocks, depth));
    win.fence_release();
    win.write(INFO_OFF + INFO_READY, &[1]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use uno_ring::{
        header, BlkRefuse, BLK_REQ_BARRIER, BLK_REQ_FLUSH, BLK_REQ_READ, BLK_REQ_WRITE, BLK_RESP_ERR_INVALID_PARAM,
        DATA_OFF, DATA_SIZE, INFO_CAPACITY, INFO_READ_ONLY, WINDOW,
    };

    /// The window's bytes and its word on the ring board.
    struct FakeWindow(Vec<u8>, u32);

    impl FakeWindow {
        fn new() -> Self {
            let mut w = FakeWindow(vec![0; WINDOW as usize], 41);
            w.write(0, &header(KIND_DISK, 3, 7, 500, 9));
            w
        }
        fn at(&self, off: u64, len: usize) -> &[u8] {
            &self.0[off as usize..off as usize + len]
        }
    }

    impl Window for FakeWindow {
        fn read(&self, off: u64, buf: &mut [u8]) {
            buf.copy_from_slice(self.at(off, buf.len()));
        }
        fn write(&mut self, off: u64, buf: &[u8]) {
            self.0[off as usize..off as usize + buf.len()].copy_from_slice(buf);
        }
        fn load_u32(&self, off: u64) -> u32 {
            assert_eq!(off % 4, 0);
            u32::from_le_bytes(self.at(off, 4).try_into().unwrap())
        }
        fn fence_acquire(&self) {}
        fn fence_release(&self) {}
        fn board(&self) -> u32 {
            self.1
        }
    }

    /// The I/O engine: operations wait in `queued` until the test runs them (in any order).
    #[derive(Default)]
    struct FakeIo {
        queued: Vec<(u32, IoOp)>,
        bytes: Vec<u8>,
        flushes: u32,
        /// Every operation fails (-EIO).
        broken: bool,
        /// Move at most this many bytes per operation (short transfers).
        short: Option<u32>,
        /// `start` refuses.
        full: bool,
    }

    impl Io for FakeIo {
        fn start(&mut self, tag: u32, op: IoOp) -> bool {
            if self.full {
                return false;
            }
            self.queued.push((tag, op));
            true
        }
    }

    impl FakeIo {
        fn new(blocks: u64) -> Self {
            FakeIo { bytes: vec![0; (blocks * BLOCK) as usize], ..Default::default() }
        }
        /// Carry out queued operation `k` against the window (a write: the server's copy of it) and
        /// the disk; its result.
        fn exec(&mut self, win: &mut FakeWindow, copy: &[u8], k: usize) -> (u32, i32) {
            let (tag, op) = self.queued.remove(k);
            if self.broken {
                return (tag, -5);
            }
            let res = match op {
                IoOp::Read { disk, win: w, len } => {
                    let n = self.short.map_or(len, |s| s.min(len)) as usize;
                    win.write(w, &self.bytes[disk as usize..disk as usize + n]);
                    n as i32
                }
                IoOp::Write { disk, win: w, len } => {
                    let n = self.short.map_or(len, |s| s.min(len)) as usize;
                    let at = (w - DATA_OFF) as usize;
                    self.bytes[disk as usize..disk as usize + n].copy_from_slice(&copy[at..at + n]);
                    n as i32
                }
                IoOp::Flush => {
                    self.flushes += 1;
                    0
                }
            };
            (tag, res)
        }
        /// Run everything queued (and what short transfers queue again), oldest first or newest first.
        fn run(&mut self, win: &mut FakeWindow, s: &mut Server, newest_first: bool) {
            while !self.queued.is_empty() {
                let k = if newest_first { self.queued.len() - 1 } else { 0 };
                let (tag, res) = self.exec(win, s.write_copy(), k);
                s.complete(self, tag, res);
            }
        }
    }

    /// The sDDF client (the VMM of the cell) with its own copies of req.tail and resp.head.
    struct Client {
        req_tail: u32,
        resp_head: u32,
    }

    fn entry(code: u32, offset: u64, block: u64, count: u16, id: u32) -> [u8; BLK_REQ_SIZE] {
        let mut r = [0u8; BLK_REQ_SIZE];
        r[0..4].copy_from_slice(&code.to_le_bytes());
        r[8..16].copy_from_slice(&offset.to_le_bytes());
        r[16..24].copy_from_slice(&block.to_le_bytes());
        r[24..26].copy_from_slice(&count.to_le_bytes());
        r[28..32].copy_from_slice(&id.to_le_bytes());
        r
    }

    impl Client {
        fn new(start: u32, win: &mut FakeWindow) -> Self {
            win.store_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD, start);
            win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, start);
            win.store_u32(BLK_RESP_Q_OFF + BLK_Q_HEAD, start);
            win.store_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL, start);
            Client { req_tail: start, resp_head: start }
        }
        fn push(&mut self, win: &mut FakeWindow, code: u32, offset: u64, block: u64, count: u16, id: u32) {
            win.write(blk_req_offset(self.req_tail % BLK_QUEUE_CAP), &entry(code, offset, block, count, id));
            self.req_tail = self.req_tail.wrapping_add(1);
            win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, self.req_tail);
        }
        /// Every response the server published: (id, status, success_count).
        fn take(&mut self, win: &mut FakeWindow) -> Vec<(u32, u32, u16)> {
            let tail = win.load_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL);
            let mut out = Vec::new();
            while self.resp_head != tail {
                let r = win.at(blk_resp_offset(self.resp_head), BLK_RESP_SIZE);
                let status = u32::from_le_bytes(r[0..4].try_into().unwrap());
                let n = u16::from_le_bytes(r[4..6].try_into().unwrap());
                let id = u32::from_le_bytes(r[8..12].try_into().unwrap());
                out.push((id, status, n));
                self.resp_head = self.resp_head.wrapping_add(1);
            }
            win.store_u32(BLK_RESP_Q_OFF + BLK_Q_HEAD, self.resp_head);
            out
        }
    }

    fn fill(win: &mut FakeWindow, offset: u64, len: u64, seed: u8) {
        let bytes: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect();
        win.write(DATA_OFF + offset, &bytes);
    }

    const BLOCKS: u64 = 4096; // 16 MiB

    fn setup(start: u32, ro: bool, depth: u32) -> (FakeWindow, FakeIo, Client, Server) {
        let mut win = FakeWindow::new();
        let client = Client::new(start, &mut win);
        let server = Server::attach(&win, 7, BLOCKS, ro, depth).unwrap();
        (win, FakeIo::new(BLOCKS), client, server)
    }

    /// Serve, run every I/O, serve again (the responses): what the client gets.
    fn round(win: &mut FakeWindow, io: &mut FakeIo, c: &mut Client, s: &mut Server, newest_first: bool) -> Vec<(u32, u32, u16)> {
        let mut out = Vec::new();
        loop {
            s.serve(win, io);
            io.run(win, s, newest_first);
            s.serve(win, io);
            let got = c.take(win);
            if got.is_empty() && io.queued.is_empty() {
                return out;
            }
            out.extend(got);
        }
    }

    #[test]
    fn write_then_read_back() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        // three writes from different data offsets, of 1, 64 and 768 blocks (the whole data area)
        fill(&mut win, 0, BLOCK, 1);
        fill(&mut win, BLOCK, 64 * BLOCK, 2);
        c.push(&mut win, BLK_REQ_WRITE, 0, 10, 1, 100);
        c.push(&mut win, BLK_REQ_WRITE, BLOCK, 20, 64, 101);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(100, BLK_RESP_OK, 1), (101, BLK_RESP_OK, 64)]);
        let whole: Vec<u8> = win.at(DATA_OFF, DATA_SIZE as usize).to_vec();
        c.push(&mut win, BLK_REQ_WRITE, 0, 1000, 768, 102);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(102, BLK_RESP_OK, 768)]);
        assert_eq!(&io.bytes[10 * 4096..11 * 4096], &whole[..4096]);
        assert_eq!(&io.bytes[1000 * 4096..1768 * 4096], &whole[..]);

        // wipe the data area, read everything back to other places
        win.write(DATA_OFF, &vec![0; DATA_SIZE as usize]);
        c.push(&mut win, BLK_REQ_READ, 2 * BLOCK, 10, 1, 200);
        c.push(&mut win, BLK_REQ_READ, 100 * BLOCK, 20, 64, 201);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(200, BLK_RESP_OK, 1), (201, BLK_RESP_OK, 64)]);
        assert_eq!(win.at(DATA_OFF + 2 * BLOCK, 4096), &io.bytes[10 * 4096..11 * 4096]);
        assert_eq!(win.at(DATA_OFF + 100 * BLOCK, 64 * 4096), &io.bytes[20 * 4096..84 * 4096]);
        c.push(&mut win, BLK_REQ_READ, 0, 1000, 768, 202);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(202, BLK_RESP_OK, 768)]);
        assert_eq!(win.at(DATA_OFF, DATA_SIZE as usize), &whole[..]);
        let k = s.counters();
        assert_eq!((k.served, k.reads, k.writes, k.io_errors), (6, 3, 3, 0));
        assert_eq!((k.answered, k.out_of_order), (6, 0)); // oldest first: in order
        // the server published its indices, and owes nothing
        assert_eq!(win.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD), 6);
        assert_eq!(win.load_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL), 6);
        assert_eq!(win.load_u32(HDR_IN_FLIGHT), 0);
    }

    #[test]
    fn parallel_and_answered_in_any_order() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, 4);
        for i in 0..10u32 {
            c.push(&mut win, BLK_REQ_READ, u64::from(i) * BLOCK, u64::from(i), 1, 50 + i);
        }
        // four at once (the depth), all started before any finished
        let p = s.serve(&mut win, &mut io);
        assert_eq!((p.responses, io.queued.len(), s.in_flight()), (0, 4, 4));
        assert_eq!(win.load_u32(HDR_IN_FLIGHT), 4);
        assert_eq!(win.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD), 4);
        // the third finishes first: its response first, and one more request starts
        let (tag, res) = io.exec(&mut win, s.write_copy(), 2);
        s.complete(&mut io, tag, res);
        assert_eq!(s.serve(&mut win, &mut io).responses, 1);
        assert_eq!(c.take(&mut win), [(52, BLK_RESP_OK, 1)]);
        assert_eq!((io.queued.len(), s.in_flight()), (4, 4));
        // the rest newest first
        let mut got = Vec::new();
        while !io.queued.is_empty() {
            io.run(&mut win, &mut s, true);
            s.serve(&mut win, &mut io);
            got.extend(c.take(&mut win));
        }
        assert_eq!(got.len(), 9);
        let mut ids: Vec<u32> = got.iter().map(|r| r.0).collect();
        assert_ne!(ids, (50..60).filter(|i| *i != 52).collect::<Vec<_>>()); // not in queue order
        ids.sort();
        assert_eq!(ids, (50..60).filter(|i| *i != 52).collect::<Vec<_>>());
        assert_eq!(s.counters().max_in_flight, 4);
        assert_eq!(win.load_u32(HDR_IN_FLIGHT), 0);
        // every one answered once; the third and most of the newest-first ones overtook one taken before them
        let k = s.counters();
        assert_eq!((k.served, k.answered), (10, 10));
        assert!(k.out_of_order >= 6 && k.out_of_order < 10, "{k:?}");
    }

    #[test]
    fn indices_wrap_around() {
        let start = u32::MAX - 2500;
        let (mut win, mut io, mut c, mut s) = setup(start, false, MAX_DEPTH);
        for round_ in 0u32..10 {
            for k in 0..500u32 {
                let i = round_ * 500 + k;
                fill(&mut win, u64::from(k % 768) * BLOCK, BLOCK, i as u8);
                c.push(&mut win, BLK_REQ_WRITE, u64::from(k % 768) * BLOCK, u64::from(i % BLOCKS as u32), 1, i);
                // one at a time through the engine, so each write sees its own data
                assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(i, BLK_RESP_OK, 1)]);
            }
        }
        assert_eq!(win.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD), start.wrapping_add(5000));
        assert!(start.wrapping_add(5000) < start); // went past u32::MAX
        c.push(&mut win, BLK_REQ_READ, 0, 4999 % BLOCKS, 1, 9);
        let expect: Vec<u8> = (0..BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(4999u32 as u8)).collect();
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(9, BLK_RESP_OK, 1)]);
        assert_eq!(win.at(DATA_OFF, BLOCK as usize), &expect[..]);
    }

    #[test]
    fn refusals_answered_and_next_served() {
        let (mut win, mut io, mut c, mut s) = setup(77, true, MAX_DEPTH);
        let cases: [(u32, u64, u64, u16, u32, BlkRefuse); 6] = [
            (9, 0, 0, 1, 1, BlkRefuse::BadCode),
            (BLK_REQ_READ, 0, 0, 0, 2, BlkRefuse::Empty),
            (BLK_REQ_READ, 100, 0, 1, 3, BlkRefuse::Data),
            (BLK_REQ_READ, DATA_SIZE - BLOCK, 0, 2, 4, BlkRefuse::Data),
            (BLK_REQ_READ, 0, BLOCKS, 1, 5, BlkRefuse::Blocks),
            (BLK_REQ_WRITE, 0, 0, 1, 6, BlkRefuse::ReadOnly),
        ];
        for (code, offset, block, count, id, _) in cases {
            c.push(&mut win, code, offset, block, count, id);
            c.push(&mut win, BLK_REQ_READ, 0, BLOCKS - 1, 1, id + 1000); // still served
        }
        let mut got = round(&mut win, &mut io, &mut c, &mut s, false);
        got.sort();
        for (_, _, _, _, id, why) in cases {
            let status = if why == BlkRefuse::ReadOnly { BLK_RESP_ERR_IO } else { BLK_RESP_ERR_INVALID_PARAM };
            assert!(got.contains(&(id, status, 0)), "{id}");
            assert!(got.contains(&(id + 1000, BLK_RESP_OK, 1)), "{id}");
        }
        assert_eq!(got.len(), 12);
        assert_eq!((s.counters().refused, s.counters().reads), (6, 6));
    }

    #[test]
    fn io_errors_answered() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        io.broken = true;
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 1);
        c.push(&mut win, BLK_REQ_WRITE, 0, 0, 100, 2);
        c.push(&mut win, BLK_REQ_FLUSH, 0, 0, 0, 3);
        let io_err = BLK_RESP_ERR_IO;
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(1, io_err, 0), (2, io_err, 0), (3, io_err, 0)]);
        assert_eq!(s.counters().io_errors, 3);
        // the engine refusing to queue is an I/O error too
        io.broken = false;
        io.full = true;
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 4);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(4, io_err, 0)]);
        assert_eq!(s.in_flight(), 0);
    }

    #[test]
    fn short_transfers_continue_inside_the_range() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        io.short = Some(4096 * 3);
        fill(&mut win, 8 * BLOCK, 64 * BLOCK, 5);
        let want = win.at(DATA_OFF + 8 * BLOCK, 64 * 4096).to_vec();
        c.push(&mut win, BLK_REQ_WRITE, 8 * BLOCK, 100, 64, 1);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(1, BLK_RESP_OK, 64)]);
        assert_eq!(&io.bytes[100 * 4096..164 * 4096], &want[..]);
        assert_eq!(&io.bytes[164 * 4096..165 * 4096], &[0; 4096][..]); // nothing past the range
        win.write(DATA_OFF, &vec![0; DATA_SIZE as usize]);
        c.push(&mut win, BLK_REQ_READ, 0, 100, 64, 2);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(2, BLK_RESP_OK, 64)]);
        assert_eq!(win.at(DATA_OFF, 64 * 4096), &want[..]);
        assert_eq!(win.at(DATA_OFF + 64 * 4096, 4096), &[0; 4096][..]);
        assert_eq!(s.counters().short, 2 * 21);
        // a transfer that makes no progress (the file shrank) is an I/O error, not a loop
        io.short = Some(0);
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 3);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false), [(3, BLK_RESP_ERR_IO, 0)]);
    }

    #[test]
    fn barrier_waits_for_everything_before() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        c.push(&mut win, BLK_REQ_WRITE, 0, 1, 1, 1);
        c.push(&mut win, BLK_REQ_WRITE, BLOCK, 2, 1, 2);
        c.push(&mut win, BLK_REQ_BARRIER, 0, 0, 0, 3);
        c.push(&mut win, BLK_REQ_READ, 0, 1, 1, 4);
        s.serve(&mut win, &mut io);
        assert_eq!(io.queued.len(), 2); // the barrier and the read wait
        assert_eq!(win.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD), 2);
        let (tag, res) = io.exec(&mut win, s.write_copy(), 1);
        s.complete(&mut io, tag, res);
        s.serve(&mut win, &mut io);
        assert_eq!(io.queued.len(), 1); // still one write before the barrier
        let (tag, res) = io.exec(&mut win, s.write_copy(), 0);
        s.complete(&mut io, tag, res);
        s.serve(&mut win, &mut io);
        assert_eq!(c.take(&mut win), [(2, BLK_RESP_OK, 1), (1, BLK_RESP_OK, 1), (3, BLK_RESP_OK, 0)]);
        assert_eq!(io.queued, [(io.queued[0].0, IoOp::Read { disk: 4096, win: DATA_OFF, len: 4096 })]);
        io.run(&mut win, &mut s, false);
        s.serve(&mut win, &mut io);
        assert_eq!(c.take(&mut win), [(4, BLK_RESP_OK, 1)]);
        assert_eq!(s.counters().barriers, 1);
    }

    #[test]
    fn hostile_req_tail_stops_the_window() {
        let (mut win, mut io, mut c, mut s) = setup(5, false, MAX_DEPTH);
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 1);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false).len(), 1);
        win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, 6 + 2000);
        let pass = s.serve(&mut win, &mut io);
        assert_eq!(pass.stop, Some(Stop::HostileReqTail(2006)));
        assert_eq!(win.load_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL), 6);
        assert_eq!(win.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD), 6);
        // a sane tail later does not bring the window back
        win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, 7);
        assert_eq!(s.serve(&mut win, &mut io), Pass::default());
        assert_eq!(s.stopped(), Some(Stop::HostileReqTail(2006)));
        // a tail behind the head is hostile too
        let (mut win, mut io, _, mut s) = setup(5, false, MAX_DEPTH);
        win.store_u32(BLK_REQ_Q_OFF + BLK_Q_TAIL, 4);
        assert_eq!(s.serve(&mut win, &mut io).stop, Some(Stop::HostileReqTail(4)));
    }

    #[test]
    fn hostile_resp_head_stops_the_window() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 1);
        win.store_u32(BLK_RESP_Q_OFF + BLK_Q_HEAD, 50); // "consumed" 50 responses never written
        assert_eq!(s.serve(&mut win, &mut io).stop, Some(Stop::HostileRespHead(50)));
        assert!(io.queued.is_empty());
        assert_eq!(win.load_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL), 0);
    }

    #[test]
    fn full_response_queue_holds_back_then_resumes() {
        let start = u32::MAX - 10;
        let (mut win, mut io, mut c, mut s) = setup(start, false, MAX_DEPTH);
        for i in 0..BLK_QUEUE_CAP {
            c.push(&mut win, BLK_REQ_BARRIER, 0, 0, 0, i);
        }
        assert_eq!(s.serve(&mut win, &mut io).responses, BLK_QUEUE_CAP);
        // the client queues more without consuming any response: nothing is taken
        for i in 0..10 {
            c.push(&mut win, BLK_REQ_FLUSH, 0, 0, 0, 5000 + i);
        }
        assert_eq!(s.serve(&mut win, &mut io), Pass::default());
        assert!(io.queued.is_empty());
        assert_eq!(c.take(&mut win).len(), BLK_QUEUE_CAP as usize);
        let got = round(&mut win, &mut io, &mut c, &mut s, false);
        assert_eq!(got, (0..10).map(|i| (5000 + i, BLK_RESP_OK, 0)).collect::<Vec<_>>());
        assert_eq!(io.flushes, 10);
        assert_eq!(s.stopped(), None);
    }

    #[test]
    fn fence_on_pause() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        for i in 0..3 {
            c.push(&mut win, BLK_REQ_WRITE, i * BLOCK, i, 1, i as u32);
        }
        s.serve(&mut win, &mut io);
        assert_eq!(s.in_flight(), 3);
        // PAUSE: the VMM plugs with three in flight and two more it had queued before
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 10);
        c.push(&mut win, BLK_REQ_READ, 0, 1, 1, 11);
        win.store_u32(HDR_PLUGGED, 1);
        let p = s.serve(&mut win, &mut io);
        assert_eq!((p.fence, s.in_flight()), (None, 5)); // the queued two are served, not dropped
        io.run(&mut win, &mut s, true);
        let p = s.serve(&mut win, &mut io);
        assert_eq!((p.responses, p.fence), (5, Some(Fence::Quiesced { drained: 5 })));
        assert!(s.quiesced());
        assert_eq!(win.load_u32(HDR_IN_FLIGHT), 0);
        // a plugged VMM that queues anyway (a broken or hostile one) gets nothing served
        c.push(&mut win, BLK_REQ_WRITE, 0, 9, 1, 20);
        assert_eq!(s.serve(&mut win, &mut io), Pass::default());
        assert!(io.queued.is_empty() && s.quiesced());
        // RESUME: the VMM unplugs, the request is taken
        win.store_u32(HDR_PLUGGED, 0);
        let p = s.serve(&mut win, &mut io);
        assert_eq!((p.fence, io.queued.len()), (Some(Fence::Unplugged), 1));
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false).len(), 6);
        // a plug with nothing going on quiesces at once, and only once
        win.store_u32(HDR_PLUGGED, 1);
        assert_eq!(s.serve(&mut win, &mut io).fence, Some(Fence::Quiesced { drained: 0 }));
        assert_eq!(s.serve(&mut win, &mut io).fence, None);
        assert_eq!(s.counters().quiesces, 2);
    }

    #[test]
    fn window_taken_away_is_not_served() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        assert!(Server::attach(&win, 8, BLOCKS, false, 8).is_none());
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 1);
        assert_eq!(round(&mut win, &mut io, &mut c, &mut s, false).len(), 1);
        c.push(&mut win, BLK_REQ_READ, 0, 0, 1, 2);
        s.serve(&mut win, &mut io);
        // DESTROY: the board says no VM, the service VM sees the sink (zeros) where the window was;
        // the read in flight finishes into it and is not answered
        win.1 = 0;
        win.0.fill(0);
        io.run(&mut win, &mut s, false);
        assert_eq!(s.serve(&mut win, &mut io).stop, Some(Stop::Gone));
        assert!(!s.still_there(&win));
        assert_eq!(win.load_u32(BLK_RESP_Q_OFF + BLK_Q_TAIL), 0);
        // the same VM's header back does not revive it
        win.write(0, &header(KIND_DISK, 3, 7, 500, 9));
        assert_eq!(s.serve(&mut win, &mut io), Pass::default());
    }

    /// F-SINK: whatever the window holds, the board decides. A window with no VM (board 0) is not
    /// attached to even with a perfect header; a server whose window was given again (a new generation)
    /// is gone even though the header names its VM; the board changing during the attach refuses it.
    #[test]
    fn the_board_decides_not_the_header() {
        let mut win = FakeWindow::new();
        Client::new(0, &mut win);
        win.1 = 0;
        assert!(Server::attach(&win, 7, BLOCKS, false, 8).is_none(), "a sunk window with a forged header");
        win.1 = 41;
        let s = Server::attach(&win, 7, BLOCKS, false, 8).unwrap();
        assert_eq!(s.gen(), 41);
        assert!(s.still_there(&win));
        win.1 = 42; // DESTROY and a new CREATE of the same window, same header bytes
        assert!(!s.still_there(&win));
        let mut io = FakeIo::new(BLOCKS);
        let mut s = s;
        assert_eq!(s.serve(&mut win, &mut io).stop, Some(Stop::Gone));
        assert!(io.queued.is_empty());
    }

    /// A window whose board word goes to 0 after `left` more loads of it (DESTROY racing the server).
    struct RacyWindow {
        w: FakeWindow,
        left: std::cell::Cell<u32>,
    }

    impl Window for RacyWindow {
        fn read(&self, off: u64, buf: &mut [u8]) {
            self.w.read(off, buf)
        }
        fn write(&mut self, off: u64, buf: &[u8]) {
            self.w.write(off, buf)
        }
        fn load_u32(&self, off: u64) -> u32 {
            self.w.load_u32(off)
        }
        fn fence_acquire(&self) {}
        fn fence_release(&self) {}
        fn board(&self) -> u32 {
            match self.left.get() {
                0 => 0,
                n => {
                    self.left.set(n - 1);
                    self.w.1
                }
            }
        }
    }

    /// F-SINK: DESTROY lands between the server's copy of a request and its use: the request is not
    /// taken (no I/O, no response, the head stays), and the pass stops the window.
    #[test]
    fn destroy_between_copy_and_use_starts_nothing() {
        let mut w = FakeWindow::new();
        let mut c = Client::new(0, &mut w);
        let s = Server::attach(&w, 7, BLOCKS, false, MAX_DEPTH).unwrap();
        c.push(&mut w, BLK_REQ_WRITE, 0, 5, 1, 1);
        c.push(&mut w, BLK_REQ_READ, 0, 6, 1, 2);
        // the pass's first look and the first request's check see the VM; the second's does not
        let mut win = RacyWindow { w, left: std::cell::Cell::new(2) };
        let (mut io, mut s) = (FakeIo::new(BLOCKS), s);
        let p = s.serve(&mut win, &mut io);
        assert_eq!(p.stop, Some(Stop::Gone));
        assert_eq!(io.queued.len(), 1, "only the request checked while the window was the VM's");
        assert_eq!(win.w.load_u32(BLK_REQ_Q_OFF + BLK_Q_HEAD), 1);
    }

    /// F-SINK: a write goes to the disk from the server's copy, made when the request was taken: what
    /// lands in the window afterwards (the sink, after DESTROY: another backend's late I/O) never
    /// reaches the disk, however late the kernel carries the write out.
    #[test]
    fn a_write_goes_from_the_copy_taken_with_it() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        fill(&mut win, 8 * BLOCK, 2 * BLOCK, 7);
        let want = win.at(DATA_OFF + 8 * BLOCK, 2 * BLOCK as usize).to_vec();
        c.push(&mut win, BLK_REQ_WRITE, 8 * BLOCK, 100, 2, 1);
        s.serve(&mut win, &mut io);
        assert_eq!(io.queued, vec![(0, IoOp::Write { disk: 100 * BLOCK, win: DATA_OFF + 8 * BLOCK, len: 2 * BLOCK as u32 })]);
        // DESTROY, and someone's late read lands where the data was
        win.1 = 0;
        fill(&mut win, 8 * BLOCK, 2 * BLOCK, 99);
        io.short = Some(BLOCK as u32); // the kernel even takes two goes at it
        io.run(&mut win, &mut s, false);
        assert_eq!(&io.bytes[(100 * BLOCK) as usize..(102 * BLOCK) as usize], &want[..]);
    }

    /// A write over the data of a write still in flight waits until it is done: its copy would
    /// overwrite the bytes the earlier write still goes to the disk from, and after DESTROY those
    /// bytes would be the sink's (here: the forged entry and data come with board 0, the earlier
    /// write's kernel copy comes after).
    #[test]
    fn a_write_waits_for_the_copy_it_would_overwrite() {
        let (mut win, mut io, mut c, mut s) = setup(0, false, MAX_DEPTH);
        fill(&mut win, 0, 2 * BLOCK, 7);
        let want = win.at(DATA_OFF, 2 * BLOCK as usize).to_vec();
        c.push(&mut win, BLK_REQ_WRITE, 0, 100, 2, 1);
        s.serve(&mut win, &mut io);
        assert_eq!(io.queued.len(), 1);
        // a part of the same data range again: it waits (live window: the VM's own order is kept too)
        fill(&mut win, 0, 2 * BLOCK, 8);
        c.push(&mut win, BLK_REQ_WRITE, BLOCK, 200, 1, 2);
        s.serve(&mut win, &mut io);
        assert_eq!(io.queued.len(), 1, "a write over a copy in flight was taken");
        // DESTROY: the sink with someone else's bytes in the data area; the first write is carried out
        win.1 = 0;
        fill(&mut win, 0, 2 * BLOCK, 99);
        io.run(&mut win, &mut s, false);
        assert_eq!(&io.bytes[(100 * BLOCK) as usize..(102 * BLOCK) as usize], &want[..]);
        assert_eq!(s.serve(&mut win, &mut io).stop, Some(Stop::Gone));
        assert!(io.queued.is_empty());
        assert!(io.bytes[(200 * BLOCK) as usize..(201 * BLOCK) as usize].iter().all(|b| *b == 0));
    }

    #[test]
    fn header_and_ready() {
        let mut win = FakeWindow::new();
        assert_eq!(owner(&win, 7), Some((500, 9)));
        assert_eq!(owner(&win, 8), None);
        publish_info(&mut win, 7, true, BLOCKS, 1000);
        assert_eq!(win.at(INFO_OFF, 11), b"uno-ring-7\0");
        assert_eq!(win.at(INFO_OFF + INFO_READ_ONLY, 2), [1, 1]); // read_only, ready
        assert_eq!(u64::from_le_bytes(win.at(INFO_OFF + INFO_CAPACITY, 8).try_into().unwrap()), BLOCKS);
        assert_eq!(u16::from_le_bytes(win.at(INFO_OFF + 70, 2).try_into().unwrap()), MAX_DEPTH as u16);
        win.write(0, &[0; HDR_SIZE]);
        assert_eq!(owner(&win, 7), None);
    }
}
