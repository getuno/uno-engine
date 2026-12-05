// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! libFuzzer target (gap 8.1): the disk backend (`uno_ring_blk::Server`, the loop of `uno-ring-blk`)
//! against a hostile VMM of the cell, on an in-memory window and a fake I/O engine.
//!
//! The input is a script: the VMM puts request entries (well-formed or not) and moves its indices
//! (right or wrong, also *while* the server reads them: `chaos`), plugs and unplugs, takes the header
//! away; the I/O engine finishes operations in any order with any result; the backend restarts.
//! Every access of the server to the window and every I/O it starts is audited against what the
//! contract allows (docs/RING_CONTRACT_1110.md §2, §4), and every response it writes is compared,
//! in order, with the one a model of the server expects.
#![no_main]

#[path = "common/input.rs"]
mod input;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use input::Input;
use libfuzzer_sys::fuzz_target;
use uno_ring::*;
use uno_ring_blk::{Fence, Io, IoOp, Server, Stop, Window, MAX_DEPTH};

const WINDOW_NO: u32 = 7;
const REQ_TAIL: u64 = BLK_REQ_Q_OFF + BLK_Q_TAIL;
const REQ_HEAD: u64 = BLK_REQ_Q_OFF + BLK_Q_HEAD;
const RESP_HEAD: u64 = BLK_RESP_Q_OFF + BLK_Q_HEAD;
const RESP_TAIL: u64 = BLK_RESP_Q_OFF + BLK_Q_TAIL;

fn dist(from: u32, to: u32) -> u32 {
    to.wrapping_sub(from)
}

/// What the model expects of a request the server took.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Answered at once with this response.
    Now([u8; BLK_RESP_SIZE]),
    /// Its I/O runs: `done` of `len` bytes moved so far.
    Io { id: u32, count: u16, len: u32, done: u32, flush: bool, disk: u64, win: u64, write: bool },
}

/// The audit shared by the window and the I/O engine.
#[derive(Default)]
struct Audit {
    blocks: u64,
    read_only: bool,
    depth: u32,
    /// The server runs (`serve` / `complete`): its accesses are checked.
    active: bool,
    /// The server said it stopped: from then on it writes nothing and starts nothing.
    stopped: bool,
    /// The fence holds (quiesced, still plugged): nothing is taken. `was_quiesced`: at the pass's start.
    quiesced: bool,
    was_quiesced: bool,
    /// What the server last loaded of the VMM's words.
    seen_tail: u32,
    seen_resp_head: u32,
    seen_plugged: u32,
    /// The server's own indices as it last wrote them (or as attach read them).
    head: u32,
    resp_tail: u32,
    /// The request taken last, not yet resolved into "answered now" or "I/O started".
    taken: Option<(u32, Result<BlkOp, BlkRefuse>)>,
    /// Responses the server owes, in the order it must write them.
    answers: VecDeque<[u8; BLK_RESP_SIZE]>,
    /// I/O in flight by tag; `continuing`: the tag just completed short (its next `start` is the rest).
    flight: Vec<Option<Expect>>,
    continuing: Option<u32>,
    /// Operations the engine holds (tag, op), finished by the script in any order.
    ops: Vec<(u32, IoOp)>,
    refuse_start: bool,
    /// Window loads in the current call (a pass must end).
    loads: u32,
    taken_total: u64,
    /// F-SINK: the generation the server attached under, and whether its last board load (after its
    /// last copy out of the window: an entry, a write's data) found it: nothing is used unless so.
    gen: u32,
    board_checked: bool,
    /// R3: responses the server wrote (its `answered` counter must say the same).
    written: u64,
}

impl Audit {
    fn owed(&self) -> u32 {
        self.flight.iter().filter(|e| e.is_some()).count() as u32 + self.answers.len() as u32
    }

    /// The request taken last was not started: it must have been answered at once.
    fn settle(&mut self) {
        let Some((id, v)) = self.taken.take() else { return };
        let r = match v {
            Err(why) => blk_resp(id, blk_refuse_status(why), 0),
            Ok(BlkOp::Barrier) => {
                // everything before it has finished (its answer may still wait for room, ahead of this one)
                assert_eq!(self.flight.iter().filter(|e| e.is_some()).count(), 0, "a barrier answered with I/O still in flight");
                blk_resp(id, BLK_RESP_OK, 0)
            }
            // the server never takes more than its depth, so a tag is always free for it
            Ok(op) => panic!("accepted request {op:?} (id {id}) answered without its I/O being started"),
        };
        self.answers.push_back(r);
    }
}

struct FakeWindow {
    /// Shared memory: the VMM may change it under a `&self` load (`race`).
    mem: RefCell<Vec<u8>>,
    audit: Rc<RefCell<Audit>>,
    /// Concurrent writes of the VMM while the server reads its words: one byte per load.
    chaos: RefCell<Vec<u8>>,
    /// The window's word on the ring board (0: DESTROY put the sink there).
    board: std::cell::Cell<u32>,
}

impl FakeWindow {
    fn word(&self, off: u64) -> u32 {
        u32::from_le_bytes(self.mem.borrow()[off as usize..off as usize + 4].try_into().unwrap())
    }
    fn set_word(&self, off: u64, v: u32) {
        self.set_bytes(off, &v.to_le_bytes());
    }
    fn set_bytes(&self, off: u64, b: &[u8]) {
        self.mem.borrow_mut()[off as usize..off as usize + b.len()].copy_from_slice(b);
    }
    fn in_window(off: u64, len: usize) {
        assert!(off <= WINDOW && len as u64 <= WINDOW - off, "access {off:#x}+{len} outside the window");
    }
    /// The VMM moves one of its words while the server is about to read it.
    fn race(&self, off: u64) {
        let Some(c) = self.chaos.borrow_mut().pop() else { return };
        let cur = self.word(off);
        let v = match c % 8 {
            0 => cur.wrapping_add(1),
            1 => cur.wrapping_add(u32::from(c >> 3)),
            2 => cur.wrapping_sub(1),
            3 => u32::from(c) << 24 | u32::from(c),
            4 => u32::from(cur == 0),
            _ => return,
        };
        self.set_word(off, v);
    }
}

impl Window for FakeWindow {
    fn read(&self, off: u64, buf: &mut [u8]) {
        Self::in_window(off, buf.len());
        let mut a = self.audit.borrow_mut();
        if a.active {
            // the server reads the header, request entries and (F-SINK) a write's data with its entry
            // (copies); everything else it loads as words
            let entry = off >= BLK_REQ_ENTRIES_OFF && off + buf.len() as u64 <= BLK_RESP_Q_OFF && buf.len() == BLK_REQ_SIZE;
            let data = off >= DATA_OFF;
            assert!(off == 0 && buf.len() == HDR_SIZE || entry || data, "server read {off:#x}+{}", buf.len());
            if entry {
                assert_eq!(off, blk_req_offset(a.head), "a request entry read at a place other than the head");
            }
            if data {
                // exactly the data of the write at the head, before it is taken
                let mut raw = [0u8; BLK_REQ_SIZE];
                let o = blk_req_offset(a.head) as usize;
                raw.copy_from_slice(&self.mem.borrow()[o..o + BLK_REQ_SIZE]);
                match blk_check(&raw, a.blocks, a.read_only).1 {
                    Ok(BlkOp::Write { count, data, .. }) => {
                        assert_eq!((off, buf.len()), (data, usize::from(count) * BLOCK as usize), "a write's data copied wrong")
                    }
                    v => panic!("data {off:#x}+{} read for {v:?}", buf.len()),
                }
            }
            if entry || data {
                a.board_checked = false;
            }
        }
        drop(a);
        buf.copy_from_slice(&self.mem.borrow()[off as usize..off as usize + buf.len()]);
    }

    fn write(&mut self, off: u64, buf: &[u8]) {
        Self::in_window(off, buf.len());
        {
            let mut a = self.audit.borrow_mut();
            if a.active {
                assert!(!a.stopped, "write {off:#x} after the server stopped");
                let info = off >= INFO_OFF && off + buf.len() as u64 <= INFO_OFF + INFO_SIZE as u64;
                if off >= BLK_RESP_ENTRIES_OFF && off < BLK_RESP_ENTRIES_OFF + u64::from(BLK_QUEUE_CAP) * BLK_RESP_SIZE as u64 {
                    // a response: at the tail, in room the VMM gave, the one the model expects next
                    assert_eq!(buf.len(), BLK_RESP_SIZE);
                    assert_eq!(off, blk_resp_offset(a.resp_tail), "a response written off the tail");
                    assert!(dist(a.seen_resp_head, a.resp_tail) < BLK_QUEUE_CAP, "a response over one not consumed");
                    a.settle();
                    let want = a.answers.pop_front().expect("a response the server does not owe");
                    assert_eq!(buf, &want[..], "response out of order or wrong");
                    a.written += 1;
                } else if !info {
                    panic!("server wrote {off:#x}+{} (not its word, not a response, not the info page)", buf.len());
                }
            }
        }
        self.set_bytes(off, buf);
    }

    fn load_u32(&self, off: u64) -> u32 {
        assert_eq!(off % 4, 0);
        Self::in_window(off, 4);
        // a load may race with the VMM: apply the next chaos byte first
        if matches!(off, REQ_TAIL | RESP_HEAD | HDR_PLUGGED) {
            self.race(off);
        }
        let v = self.word(off);
        let mut a = self.audit.borrow_mut();
        a.loads += 1;
        assert!(a.loads < 64 * 1024, "a pass that does not end");
        match off {
            REQ_TAIL => a.seen_tail = v,
            RESP_HEAD => a.seen_resp_head = v,
            HDR_PLUGGED => {
                a.seen_plugged = v;
                if v == 0 {
                    a.quiesced = false; // the server lifts the fence as soon as it sees the plug gone
                }
            }
            REQ_HEAD | RESP_TAIL if !a.active => {}
            _ if a.active => panic!("server loaded {off:#x}"),
            _ => {}
        }
        v
    }

    fn store_u32(&mut self, off: u64, v: u32) {
        assert_eq!(off % 4, 0);
        Self::in_window(off, 4);
        {
            let mut a = self.audit.borrow_mut();
            if a.active {
                assert!(!a.stopped, "store {off:#x} after the server stopped");
                match off {
                    REQ_HEAD => {
                        assert!(!a.quiesced, "a request taken while quiesced");
                        assert!(a.board_checked, "a request taken without the board looked at after its copy");
                        assert_eq!(v, a.head.wrapping_add(1), "the request head moves by one");
                        assert!(dist(a.head, a.seen_tail) >= 1 && dist(a.head, a.seen_tail) <= BLK_QUEUE_CAP, "taken past the tail");
                        a.settle();
                        let mut raw = [0u8; BLK_REQ_SIZE];
                        let o = blk_req_offset(a.head) as usize;
                        raw.copy_from_slice(&self.mem.borrow()[o..o + BLK_REQ_SIZE]);
                        let (blocks, ro) = (a.blocks, a.read_only);
                        a.taken = Some(blk_check(&raw, blocks, ro));
                        a.taken_total += 1;
                        a.head = v;
                    }
                    RESP_TAIL => {
                        assert_eq!(v, a.resp_tail.wrapping_add(1), "the response tail moves by one");
                        a.resp_tail = v;
                        assert!(dist(a.seen_resp_head, v) <= BLK_QUEUE_CAP, "more responses than the queue holds");
                    }
                    HDR_IN_FLIGHT => {
                        a.settle();
                        assert_eq!(v, a.owed(), "in_flight is not what the server owes");
                    }
                    INFO_OFF.. if off < INFO_OFF + INFO_SIZE as u64 => {}
                    _ => panic!("server stored {off:#x}"),
                }
            }
        }
        self.set_word(off, v);
    }

    fn fence_acquire(&self) {}
    fn fence_release(&self) {}

    fn board(&self) -> u32 {
        let mut a = self.audit.borrow_mut();
        if a.active {
            // DESTROY may land at any moment of a pass
            if self.chaos.borrow_mut().pop().is_some_and(|c| c % 8 == 7) {
                self.board.set(0);
            }
            a.board_checked = self.board.get() == a.gen;
        }
        self.board.get()
    }
}

struct FakeIo {
    audit: Rc<RefCell<Audit>>,
}

impl Io for FakeIo {
    fn start(&mut self, tag: u32, op: IoOp) -> bool {
        let mut a = self.audit.borrow_mut();
        // (the rest of a short transfer may still be started after a stop: the I/O was in flight)
        assert!(!a.stopped || a.continuing == Some(tag), "I/O started after the server stopped");
        assert!(tag < a.depth, "tag {tag} past the depth");
        // ranges: inside the data area and inside the disk; no write to a read-only disk
        match op {
            IoOp::Read { disk, win, len } | IoOp::Write { disk, win, len } => {
                assert!(len > 0 && win >= DATA_OFF && win.checked_add(len.into()).is_some_and(|e| e <= WINDOW), "window range {win:#x}+{len}");
                let end = disk.checked_add(len.into());
                assert!(end.is_some_and(|e| u128::from(e) <= u128::from(a.blocks) * u128::from(BLOCK)), "disk range {disk:#x}+{len} past {} blocks", a.blocks);
                assert!(!(a.read_only && matches!(op, IoOp::Write { .. })), "a write to a read-only disk");
            }
            IoOp::Flush => {}
        }
        if a.continuing == Some(tag) {
            // the rest of a short transfer: exactly the bytes not moved yet
            let Some(Expect::Io { disk, win, len, done, write, flush: false, .. }) = a.flight[tag as usize] else {
                panic!("continuation of tag {tag} that is not a transfer in flight");
            };
            let (d, w, l) = (disk + u64::from(done), win + u64::from(done), len - done);
            let want = if write { IoOp::Write { disk: d, win: w, len: l } } else { IoOp::Read { disk: d, win: w, len: l } };
            assert_eq!(op, want, "the rest of a short transfer");
            a.continuing = None;
        } else {
            assert!(a.flight[tag as usize].is_none(), "tag {tag} given out twice");
            assert!(!a.quiesced, "I/O started while quiesced");
            assert!(a.board_checked, "I/O started without the board looked at after the request's copy");
            let (id, v) = a.taken.take().expect("I/O started for no request taken");
            let e = match v {
                Ok(BlkOp::Read { block, count, data }) | Ok(BlkOp::Write { block, count, data }) => {
                    let write = matches!(v, Ok(BlkOp::Write { .. }));
                    let len = u32::from(count) * BLOCK as u32;
                    let want = if write {
                        IoOp::Write { disk: block * BLOCK, win: data, len }
                    } else {
                        IoOp::Read { disk: block * BLOCK, win: data, len }
                    };
                    assert_eq!(op, want, "I/O differs from the request checked");
                    Expect::Io { id, count, len, done: 0, flush: false, disk: block * BLOCK, win: data, write }
                }
                Ok(BlkOp::Flush) => {
                    assert_eq!(op, IoOp::Flush);
                    Expect::Io { id, count: 0, len: 0, done: 0, flush: true, disk: 0, win: 0, write: false }
                }
                other => panic!("I/O {op:?} started for {other:?}"),
            };
            if a.refuse_start {
                // the server answers it with an I/O error at once
                a.answers.push_back(blk_resp(id, BLK_RESP_ERR_IO, 0));
                return false;
            }
            a.flight[tag as usize] = Some(e);
            a.ops.push((tag, op));
            return true;
        }
        if a.refuse_start {
            // a continuation the engine refuses: the request fails at once
            if let Some(Expect::Io { id, .. }) = a.flight[tag as usize].take() {
                a.answers.push_back(blk_resp(id, BLK_RESP_ERR_IO, 0));
            }
            return false;
        }
        a.ops.push((tag, op));
        true
    }
}

/// The model's outcome of an I/O of tag `tag` finishing with `res` (as the server must see it).
fn finish(a: &mut Audit, tag: u32, res: i32) {
    let Some(Expect::Io { id, count, len, done, flush, .. }) = a.flight[tag as usize] else { return };
    let ok = if flush {
        Some(res == 0)
    } else if res < 0 || res == 0 || res as u32 > len - done {
        Some(false)
    } else if done + res as u32 == len {
        Some(true)
    } else {
        None // short: continued
    };
    match ok {
        Some(ok) => {
            a.flight[tag as usize] = None;
            a.answers.push_back(if ok { blk_resp(id, BLK_RESP_OK, count) } else { blk_resp(id, BLK_RESP_ERR_IO, 0) });
        }
        None => {
            if let Some(Expect::Io { done: d, .. }) = a.flight[tag as usize].as_mut() {
                *d += res as u32;
            }
            a.continuing = Some(tag);
        }
    }
}

thread_local! {
    static MEM: RefCell<Vec<u8>> = RefCell::new(vec![0; WINDOW as usize]);
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input::new(data);
    let blocks = match inp.u8() % 4 {
        0 => 1,
        1 => u64::from(inp.u16()) + 1,
        2 => 768,
        _ => u64::from(inp.u32()) + 1,
    };
    let read_only = inp.bool();
    let depth_arg = u32::from(inp.u8());
    let depth = depth_arg.clamp(1, MAX_DEPTH);
    let start = inp.index_near(0).wrapping_sub(512);

    let audit = Rc::new(RefCell::new(Audit { blocks, read_only, depth, flight: vec![None; depth as usize], ..Default::default() }));
    let mem = MEM.with(|m| {
        let mut m = std::mem::take(&mut *m.borrow_mut());
        if m.len() != WINDOW as usize {
            m = vec![0; WINDOW as usize];
        }
        m[..DATA_OFF as usize].fill(0);
        m
    });
    let mut win =
        FakeWindow { mem: RefCell::new(mem), audit: audit.clone(), chaos: RefCell::new(Vec::new()), board: 41.into() };
    win.write(0, &header(KIND_DISK, 3, WINDOW_NO, 500, 9));
    for off in [REQ_HEAD, REQ_TAIL, RESP_HEAD, RESP_TAIL] {
        win.store_u32(off, start);
    }
    let mut io = FakeIo { audit: audit.clone() };
    let attach = |win: &FakeWindow| {
        let s = Server::attach(win, WINDOW_NO, blocks, read_only, depth_arg).expect("a disk header");
        let mut a = audit.borrow_mut();
        a.head = win.word(REQ_HEAD);
        a.resp_tail = win.word(RESP_TAIL);
        assert_eq!(s.gen(), win.board.get(), "attached under another generation than the board's");
        a.gen = s.gen();
        s
    };
    let mut server = attach(&win);
    // the VMM's own copies of its indices
    let (mut tail, mut resp_head) = (start, start);

    let mut steps = 0;
    while !inp.is_empty() && steps < 400 {
        steps += 1;
        match inp.u8() % 12 {
            // the VMM queues requests
            0 | 1 => {
                for _ in 0..1 + inp.u8() % 8 {
                    let mut e: [u8; BLK_REQ_SIZE] = inp.bytes();
                    if inp.u8() % 4 != 0 {
                        // mostly well-formed: a known code, a block-aligned offset, a small count
                        let code = u32::from(e[0] % 4);
                        e[0..4].copy_from_slice(&code.to_le_bytes());
                        let off = u64::from(e[8] % 255) * BLOCK;
                        e[8..16].copy_from_slice(&off.to_le_bytes());
                        let blk = u64::from(u16::from_le_bytes([e[16], e[17]])) % (blocks + 2);
                        e[16..24].copy_from_slice(&blk.to_le_bytes());
                        let count = u16::from(e[24] % 9);
                        e[24..26].copy_from_slice(&count.to_le_bytes());
                    }
                    win.set_bytes(blk_req_offset(tail), &e);
                    tail = tail.wrapping_add(1);
                }
                win.set_word(REQ_TAIL, tail);
            }
            // a hostile request tail
            2 => {
                tail = inp.index_near(tail);
                win.set_word(REQ_TAIL, tail);
            }
            // the VMM consumes responses: all, some, or claims what it cannot
            3 => {
                let t = win.word(RESP_TAIL);
                resp_head = match inp.u8() % 4 {
                    0 => inp.index_near(resp_head),
                    1 => resp_head.wrapping_add(u32::from(inp.u8()).min(dist(resp_head, t))),
                    _ => t,
                };
                win.set_word(RESP_HEAD, resp_head);
            }
            // plug / unplug
            4 => {
                let p = if inp.bool() { 0 } else { u32::from(inp.u8()) };
                win.set_word(HDR_PLUGGED, p);
            }
            // a pass, with the VMM racing on its words or not
            5 | 6 => {
                *win.chaos.borrow_mut() = if inp.u8() % 4 == 0 { inp.slice(16).to_vec() } else { Vec::new() };
                {
                    let mut a = audit.borrow_mut();
                    a.active = true;
                    a.loads = 0;
                    a.was_quiesced = a.quiesced;
                }
                let pass = server.serve(&mut win, &mut io);
                let mut a = audit.borrow_mut();
                a.settle();
                a.active = false;
                if let Some(s) = pass.stop {
                    a.stopped = true;
                    match s {
                        Stop::HostileReqTail(t) => assert!(dist(a.head, t) > BLK_QUEUE_CAP),
                        Stop::HostileRespHead(h) => assert!(dist(h, a.resp_tail) > BLK_QUEUE_CAP),
                        Stop::Gone => {}
                    }
                }
                assert_eq!(server.stopped().is_some(), a.stopped);
                match pass.fence {
                    Some(Fence::Quiesced { .. }) => {
                        assert!(a.seen_plugged != 0 && a.head == a.seen_tail && a.owed() == 0, "quiesced while not still");
                        a.quiesced = true;
                    }
                    Some(Fence::Unplugged) => assert!(a.was_quiesced && !a.quiesced, "unplugged without a quiesce"),
                    None => {}
                }
                if std::env::var_os("FUZZ_DEBUG").is_some() { eprintln!("pass {pass:?} seen_plugged {} tail {} head {} owed {} stopped {:?}", a.seen_plugged, a.seen_tail, a.head, a.owed(), server.stopped()); }
                if !a.stopped {
                    // (a server that stopped keeps whatever fence it had: it does nothing any more)
                    assert_eq!(server.quiesced(), a.quiesced);
                }
                if !a.stopped {
                    assert_eq!(server.in_flight(), a.flight.iter().filter(|e| e.is_some()).count() as u32);
                    assert!(a.owed() <= depth + BLK_QUEUE_CAP);
                }
                assert_eq!(server.counters().served, a.taken_total);
                // R3 counters: one answer per response written, out of order only among those taken
                let k = server.counters();
                assert_eq!(k.answered, a.written, "answered is not the responses written");
                assert!(k.out_of_order <= k.served, "more out of order than taken");
                drop(a); // unconsumed() loads from the window, which audits
                assert!(server.unconsumed(&win) <= BLK_QUEUE_CAP);
                win.chaos.borrow_mut().clear();
            }
            // the engine finishes an operation: fully, short, with an error, with nonsense
            7 | 8 => {
                let n = audit.borrow().ops.len();
                if n == 0 {
                    continue;
                }
                let k = usize::from(inp.u8()) % n;
                let (tag, op) = audit.borrow_mut().ops.remove(k);
                let len = match op {
                    IoOp::Read { len, .. } | IoOp::Write { len, .. } => len as i32,
                    IoOp::Flush => 0,
                };
                let res = match inp.u8() % 8 {
                    0 => -5,
                    1 => 0,
                    2 => len / 2,
                    3 => len - 512,
                    4 => len + 4096,
                    5 => inp.u32() as i32,
                    _ => len,
                };
                let mut a = audit.borrow_mut();
                a.active = true;
                a.loads = 0;
                finish(&mut a, tag, res);
                drop(a);
                server.complete(&mut io, tag, res);
                let mut a = audit.borrow_mut();
                a.active = false;
                assert_eq!(a.continuing, None, "a short transfer not continued");
            }
            // a completion for a tag that has nothing in flight
            9 => {
                let tag = if inp.bool() { inp.u32() } else { u32::from(inp.u8()) };
                let busy = audit.borrow().flight.get(tag as usize).is_some_and(|e| e.is_some());
                if !busy {
                    audit.borrow_mut().active = true;
                    server.complete(&mut io, tag, inp.u32() as i32);
                    audit.borrow_mut().active = false;
                }
            }
            // the engine refuses new work / takes it again
            10 => {
                let r = inp.bool();
                audit.borrow_mut().refuse_start = r;
            }
            // the header goes and maybe comes back (another VM's), the board changes, or the backend restarts
            _ => match inp.u8() % 4 {
                0 => {
                    let at = usize::from(inp.u8()) % HDR_SIZE;
                    let b = win.mem.borrow()[at] ^ (inp.u8() | 1);
                    win.set_bytes(at as u64, &[b]);
                }
                1 => {
                    let h = header(KIND_DISK, 3, WINDOW_NO, 500, if inp.bool() { 9 } else { 10 });
                    win.set_bytes(0, &h);
                }
                // F-SINK: DESTROY (the board says no VM; the header and queues stay, as a late read
                // into the sink would leave them), the window given again, or the word back
                2 => {
                    let g = audit.borrow().gen;
                    win.board.set(match inp.u8() % 3 {
                        0 => 0,
                        1 => ring_gen_next(g),
                        _ => g,
                    });
                    if win.board.get() != g {
                        assert!(!server.still_there(&win), "a window on the board under another generation is still served");
                    }
                }
                _ => {
                    // restart: in-flight I/O is gone with the old process; the VMM may have scribbled
                    // over the server's words in the window
                    if Server::attach(&win, WINDOW_NO, blocks, read_only, depth_arg).is_none() {
                        continue;
                    }
                    if inp.bool() {
                        let h = inp.index_near(win.word(REQ_HEAD));
                        win.set_word(REQ_HEAD, h);
                        let t = inp.index_near(win.word(RESP_TAIL));
                        win.set_word(RESP_TAIL, t);
                    }
                    let mut a = audit.borrow_mut();
                    a.ops.clear();
                    a.flight = vec![None; depth as usize];
                    a.answers.clear();
                    a.taken = None;
                    a.continuing = None;
                    a.stopped = false;
                    a.quiesced = false;
                    a.taken_total = 0;
                    a.written = 0;
                    drop(a);
                    server = attach(&win);
                }
            },
        }
    }
    let mem = std::mem::take(&mut *win.mem.borrow_mut());
    MEM.with(|m| *m.borrow_mut() = mem);
});
