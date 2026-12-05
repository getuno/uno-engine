// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! libFuzzer target (gap 8.1): the network backend (`uno_ring_blk::net::NetServer`, the loop of
//! `uno-ring-net`) against a hostile VMM of the cell and hostile frames from the tap, on an
//! in-memory window.
//!
//! The VMM offers rx buffers and queues guest frames (named right or wrong, from the guest or forged),
//! moves its indices (right or wrong, also while the server reads them), takes the header away; the tap
//! brings frames of any length and address. The server's every access to the window is audited against
//! what the contract allows it (docs/RING_CONTRACT_1110.md §2, R4), and what it hands on is checked: a
//! frame it sends to the tap is one the guest put in a buffer of the tx area and carries the guest's
//! source; a frame it gives the guest lands in an rx buffer the VMM offered and is for the guest.
#![no_main]

#[path = "common/input.rs"]
mod input;

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use input::Input;
use libfuzzer_sys::fuzz_target;
use uno_ring::*;
use uno_ring_blk::net::{Guest, NetServer};
use uno_ring_blk::Window;

const WINDOW_NO: u32 = 5;
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 7];
const IP: [u8; 4] = [10, 77, 0, 2];

const QUEUES: [u64; 4] = [NET_RX_FREE_OFF, NET_RX_ACTIVE_OFF, NET_TX_FREE_OFF, NET_TX_ACTIVE_OFF];

fn dist(from: u16, to: u16) -> u32 {
    u32::from(to.wrapping_sub(from))
}

/// Reference "from the guest": Ethernet II source, ARP sender (hardware and IPv4, or 0.0.0.0), IPv4 source.
fn ref_from_guest(f: &[u8]) -> bool {
    // v13/frame_filter.c verdict(), armed with the guest's addresses, transliterated
    if f.len() < 14 || f[6..12] != MAC {
        return false;
    }
    let p = &f[14..];
    match (f[12], f[13]) {
        (0x08, 0x06) => p.len() >= 28 && p[0..6] == [0, 1, 8, 0, 6, 4] && p[8..14] == MAC && (p[14..18] == [0; 4] || p[14..18] == IP),
        (0x08, 0x00) => p.len() >= 20 && p[0] >> 4 == 4 && p[12..16] == IP,
        _ => false,
    }
}

#[derive(Default)]
struct Audit {
    active: bool,
    stopped: bool,
    /// What the server last loaded of the VMM's words, by offset.
    seen: HashMap<u64, u16>,
    /// The server's own indices (rx free head, rx active tail, tx active head) as it last stored them.
    own: HashMap<u64, u16>,
    /// The buffer the current `rx_give` may write into (from `rx_take`), and the frame.
    rx_buf: Option<(NetBuf, Vec<u8>)>,
    rx_written: bool,
    /// tx buffers taken from tx active (by offset in the area), not yet handed back.
    tx_taken: HashMap<u64, u32>,
    loads: u32,
    /// F-SINK: the generation the server attached under; the server saw the board without it (from
    /// then on it must not touch the window); a live board load came after the last frame copied out.
    gen: u32,
    dead_seen: bool,
    tx_checked: bool,
}

struct FakeWindow {
    mem: RefCell<Vec<u8>>,
    audit: Rc<RefCell<Audit>>,
    chaos: RefCell<Vec<u8>>,
    /// The window's word on the ring board (0: DESTROY put the sink there).
    board: std::cell::Cell<u32>,
}

impl FakeWindow {
    fn get(&self, off: u64, n: usize) -> Vec<u8> {
        self.mem.borrow()[off as usize..off as usize + n].to_vec()
    }
    fn set(&self, off: u64, b: &[u8]) {
        self.mem.borrow_mut()[off as usize..off as usize + b.len()].copy_from_slice(b);
    }
    fn w16(&self, off: u64) -> u16 {
        u16::from_le_bytes(self.get(off, 2).try_into().unwrap())
    }
    fn set16(&self, off: u64, v: u16) {
        self.set(off, &v.to_le_bytes());
    }
    fn in_window(off: u64, len: usize) {
        assert!(off <= WINDOW && len as u64 <= WINDOW - off, "access {off:#x}+{len} outside the window");
    }
    /// The VMM's own index words (tails of rx free / tx active, heads of rx active / tx free; tx free's
    /// tail too, which it writes once at its start).
    fn vmm_word(off: u64) -> bool {
        off == NET_RX_FREE_OFF + NET_Q_TAIL
            || off == NET_TX_ACTIVE_OFF + NET_Q_TAIL
            || off == NET_RX_ACTIVE_OFF + NET_Q_HEAD
            || off == NET_TX_FREE_OFF + NET_Q_HEAD
    }
    fn race(&self, off: u64) {
        let Some(c) = self.chaos.borrow_mut().pop() else { return };
        let cur = self.w16(off);
        let v = match c % 6 {
            0 => cur.wrapping_add(1),
            1 => cur.wrapping_add(u16::from(c >> 3)),
            2 => cur.wrapping_sub(1),
            3 => u16::from(c) << 8 | u16::from(c),
            _ => return,
        };
        self.set16(off, v);
    }
}

impl Window for FakeWindow {
    fn read(&self, off: u64, buf: &mut [u8]) {
        Self::in_window(off, buf.len());
        if self.audit.borrow().active {
            let desc = QUEUES.iter().any(|&q| off >= q + NET_Q_ENTRIES && off + 16 <= q + 0x4000) && buf.len() == NET_DESC_SIZE;
            let tx = off >= NET_TX_DATA_OFF && off + buf.len() as u64 <= WINDOW && buf.len() <= NET_FRAME_MAX as usize;
            assert!(off == 0 && buf.len() == HDR_SIZE || desc || tx, "server read {off:#x}+{}", buf.len());
            if tx {
                // a frame read out of a whole buffer of the tx area
                let rel = off - NET_TX_DATA_OFF;
                assert!(rel % NET_BUF == 0 && rel + NET_BUF <= NET_TX_DATA_SIZE, "a tx read off a buffer: {off:#x}");
                self.audit.borrow_mut().tx_checked = false;
            }
        }
        buf.copy_from_slice(&self.mem.borrow()[off as usize..off as usize + buf.len()]);
    }

    fn write(&mut self, off: u64, buf: &[u8]) {
        Self::in_window(off, buf.len());
        {
            let mut a = self.audit.borrow_mut();
            if a.active {
                assert!(!a.stopped, "write {off:#x} after the server stopped");
                let rx_active = off >= NET_RX_ACTIVE_OFF + NET_Q_ENTRIES && off + 16 <= NET_RX_ACTIVE_OFF + 0x4000;
                let tx_free = off >= NET_TX_FREE_OFF + NET_Q_ENTRIES && off + 16 <= NET_TX_FREE_OFF + 0x4000;
                let info = off >= INFO_OFF && off + buf.len() as u64 <= INFO_OFF + NET_INFO_SIZE as u64;
                if off >= NET_RX_DATA_OFF && off < NET_RX_DATA_OFF + NET_RX_DATA_SIZE {
                    // the frame, into the buffer rx_take gave, whole
                    let (b, f) = a.rx_buf.clone().expect("rx data written with no buffer taken");
                    assert_eq!((off, buf), (b.data, &f[..]), "rx data write is not the frame into its buffer");
                    assert!(f.len() <= NET_FRAME_MAX as usize && off + f.len() as u64 <= b.data + NET_BUF);
                    assert!(net_frame_for(&f, MAC), "a frame given to the guest that is not for it");
                    a.rx_written = true;
                } else if rx_active {
                    // its descriptor, at the tail, after the frame
                    assert_eq!(buf.len(), NET_DESC_SIZE);
                    let t = a.own[&(NET_RX_ACTIVE_OFF + NET_Q_TAIL)];
                    assert_eq!(off, net_entry_offset(NET_RX_ACTIVE_OFF, t), "rx active entry off the tail");
                    let (b, f) = a.rx_buf.clone().expect("rx active entry with no frame");
                    assert!(a.rx_written, "descriptor before the frame");
                    assert_eq!(buf, &net_desc(b.offset, f.len() as u16)[..]);
                } else if tx_free {
                    // a tx buffer handed back: one taken from tx active, empty
                    assert_eq!(buf.len(), NET_DESC_SIZE);
                    let d: [u8; 16] = buf.try_into().unwrap();
                    let off_b = u64::from_le_bytes(d[0..8].try_into().unwrap());
                    assert!(off_b % NET_BUF == 0 && off_b <= NET_TX_DATA_SIZE - NET_BUF, "tx free gets no buffer of the area");
                    assert_eq!(&d[8..], &[0; 8], "tx buffer handed back not empty");
                    let n = a.tx_taken.get_mut(&off_b).expect("tx buffer handed back that was not taken");
                    *n -= 1;
                    if *n == 0 {
                        a.tx_taken.remove(&off_b);
                    }
                } else if !info {
                    panic!("server wrote {off:#x}+{}", buf.len());
                }
            }
        }
        self.set(off, buf);
    }

    fn load_u16(&self, off: u64) -> u16 {
        assert_eq!(off % 2, 0);
        Self::in_window(off, 2);
        if Self::vmm_word(off) || off == NET_TX_FREE_OFF + NET_Q_TAIL {
            self.race(off);
        }
        let v = self.w16(off);
        let mut a = self.audit.borrow_mut();
        if a.active {
            a.loads += 1;
            assert!(a.loads < 64 * 1024, "a call that does not end");
            assert!(
                Self::vmm_word(off) || off == NET_TX_FREE_OFF + NET_Q_TAIL,
                "server loaded {off:#x} (one of its own indices, which it must keep a copy of)"
            );
            a.seen.insert(off, v);
        }
        v
    }

    fn store_u16(&mut self, off: u64, v: u16) {
        assert_eq!(off % 2, 0);
        Self::in_window(off, 2);
        {
            let mut a = self.audit.borrow_mut();
            if a.active {
                assert!(!a.stopped, "store {off:#x} after the server stopped");
                let rx_free_head = NET_RX_FREE_OFF + NET_Q_HEAD;
                let tx_active_head = NET_TX_ACTIVE_OFF + NET_Q_HEAD;
                let rx_active_tail = NET_RX_ACTIVE_OFF + NET_Q_TAIL;
                let tx_free_tail = NET_TX_FREE_OFF + NET_Q_TAIL;
                if off == rx_free_head || off == tx_active_head {
                    // a consumer's head: by one, never past the producer's tail it saw
                    let q = off - NET_Q_HEAD;
                    let h = a.own[&off];
                    assert_eq!(v, h.wrapping_add(1), "head {off:#x} moves by one");
                    let t = a.seen[&(q + NET_Q_TAIL)];
                    assert!(dist(h, t) >= 1 && dist(h, t) <= NET_QUEUE_CAP, "head {off:#x} past the tail");
                    if off == tx_active_head {
                        // remember the buffer taken, if it is one (it may come back to tx free)
                        let d = self.get(net_entry_offset(q, h), 16);
                        let o = u64::from_le_bytes(d[0..8].try_into().unwrap());
                        if o % NET_BUF == 0 && o <= NET_TX_DATA_SIZE - NET_BUF {
                            *a.tx_taken.entry(o).or_default() += 1;
                        }
                    }
                    a.own.insert(off, v);
                } else if off == rx_active_tail {
                    let t = a.own[&off];
                    assert_eq!(v, t.wrapping_add(1));
                    let head = a.seen[&(NET_RX_ACTIVE_OFF + NET_Q_HEAD)];
                    assert!(dist(head, v) <= NET_QUEUE_CAP, "rx active over-filled");
                    assert!(a.rx_written);
                    a.rx_buf = None;
                    a.own.insert(off, v);
                } else if off == tx_free_tail {
                    let t = a.seen[&off];
                    assert_eq!(v, t.wrapping_add(1), "tx free tail moves by one from what it read");
                    let head = a.seen[&(NET_TX_FREE_OFF + NET_Q_HEAD)];
                    assert!(dist(head, v) <= NET_QUEUE_CAP, "tx free over-filled");
                } else {
                    panic!("server stored u16 {off:#x}");
                }
            }
        }
        self.set16(off, v);
    }

    fn load_u32(&self, off: u64) -> u32 {
        assert_eq!(off % 4, 0);
        Self::in_window(off, 4);
        let ok = off == HDR_PLUGGED
            || (NET_HDR_DROPPED..=NET_HDR_DROPPED_IP).contains(&off)
            || QUEUES.iter().any(|&q| off == q + NET_Q_SIGNALLED);
        assert!(!self.audit.borrow().active || ok, "server loaded u32 {off:#x}");
        u32::from_le_bytes(self.get(off, 4).try_into().unwrap())
    }

    fn store_u32(&mut self, off: u64, v: u32) {
        assert_eq!(off % 4, 0);
        Self::in_window(off, 4);
        {
            let a = self.audit.borrow();
            if a.active {
                assert!(!a.stopped, "store {off:#x} after the server stopped");
                let ok = QUEUES.iter().any(|&q| off == q + NET_Q_SIGNALLED) || off == INFO_OFF + NET_INFO_READY;
                assert!(ok, "server stored u32 {off:#x}");
            }
        }
        self.set(off, &v.to_le_bytes());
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
            let live = self.board.get() == a.gen;
            a.tx_checked = live;
            if !live {
                a.dead_seen = true;
                a.stopped = true; // the server must not touch the window any more
            }
        }
        self.board.get()
    }
}

thread_local! {
    static MEM: RefCell<Vec<u8>> = RefCell::new(vec![0; WINDOW as usize]);
}

/// A frame: mostly from / for the guest, with its fields set or not, of any length.
fn frame(inp: &mut Input, guest_src: bool) -> Vec<u8> {
    let len = match inp.u8() % 4 {
        0 => usize::from(inp.u16() % 2100),
        1 => 14 + usize::from(inp.u8() % 40),
        2 => 1514 - usize::from(inp.u8() % 4),
        _ => 60,
    };
    let mut f = vec![0u8; len];
    let n = len.min(64);
    let src = inp.slice(n);
    f[..src.len()].copy_from_slice(src);
    let sel = inp.u8();
    let mut put = |at: usize, b: &[u8]| {
        if f.len() >= at + b.len() {
            f[at..at + b.len()].copy_from_slice(b);
        }
    };
    if sel & 1 != 0 {
        put(if guest_src { 6 } else { 0 }, &MAC);
    }
    if sel & 2 != 0 {
        put(12, &if sel & 4 != 0 { ETH_ARP } else { ETH_IP4 }.to_be_bytes());
    }
    if sel & 8 != 0 {
        put(22, &MAC);
    }
    if sel & 16 != 0 {
        put(28, &IP);
    }
    if sel & 32 != 0 {
        put(26, &IP);
    }
    if sel & 64 != 0 && !f.is_empty() {
        f[0] |= 1; // multicast / broadcast
    }
    if sel & 128 != 0 && f.len() >= 20 {
        // a well-formed ARP / IPv4 header start (shape and version)
        if f[13] == 0x06 {
            f[14..20].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
        } else {
            f[14] = 0x45;
        }
    }
    f
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input::new(data);
    let audit = Rc::new(RefCell::new(Audit::default()));
    let mem = MEM.with(|m| {
        let mut m = std::mem::take(&mut *m.borrow_mut());
        if m.len() != WINDOW as usize {
            m = vec![0; WINDOW as usize];
        }
        m[..DATA_OFF as usize].fill(0);
        m
    });
    let mut win = FakeWindow { mem: RefCell::new(mem), audit: audit.clone(), chaos: RefCell::new(Vec::new()), board: 17.into() };
    win.set(0, &header(KIND_NET, 3, WINDOW_NO, 600, 2));
    // the VMM's start: indices from anywhere (a restarted backend finds them where they were)
    let start = inp.u16();
    for q in QUEUES {
        win.set16(q + NET_Q_HEAD, start);
        win.set16(q + NET_Q_TAIL, start);
    }
    let guest = Guest { mac: MAC, ip4: IP };
    let attach = |win: &FakeWindow| {
        let s = NetServer::attach(win, WINDOW_NO, guest).expect("a network header");
        let mut a = audit.borrow_mut();
        for off in [NET_RX_FREE_OFF + NET_Q_HEAD, NET_RX_ACTIVE_OFF + NET_Q_TAIL, NET_TX_ACTIVE_OFF + NET_Q_HEAD] {
            a.own.insert(off, win.w16(off));
        }
        a.stopped = false;
        a.tx_taken.clear();
        a.rx_buf = None;
        assert_eq!(s.gen(), win.board.get(), "attached under another generation than the board's");
        a.gen = s.gen();
        a.dead_seen = false;
        s
    };
    let mut s = attach(&win);
    let mut hdr_at_attach = win.get(0, HDR_SIZE);
    audit.borrow_mut().active = true;
    s.publish_info(&mut win, [2, 0x75, 0x6e, 0x6f, 0, 5]);
    audit.borrow_mut().active = false;
    let mut out = [0u8; NET_BUF as usize];

    let run = |f: &mut dyn FnMut()| {
        {
            let mut a = audit.borrow_mut();
            a.active = true;
            a.loads = 0;
        }
        f();
        audit.borrow_mut().active = false;
    };

    let mut steps = 0;
    while !inp.is_empty() && steps < 300 {
        steps += 1;
        *win.chaos.borrow_mut() = if inp.u8() % 4 == 0 { inp.slice(8).to_vec() } else { Vec::new() };
        match inp.u8() % 10 {
            // the VMM offers rx buffers (mostly real ones)
            0 => {
                let mut t = win.w16(NET_RX_FREE_OFF + NET_Q_TAIL);
                for _ in 0..1 + inp.u8() % 16 {
                    let off = if inp.u8() % 4 == 0 { inp.u64() } else { u64::from(inp.u16() % 768) * NET_BUF };
                    win.set(net_entry_offset(NET_RX_FREE_OFF, t), &net_desc(off, inp.u16()));
                    t = t.wrapping_add(1);
                }
                win.set16(NET_RX_FREE_OFF + NET_Q_TAIL, t);
            }
            // the guest sends frames (the VMM fills tx buffers and queues them)
            1 | 2 => {
                let mut t = win.w16(NET_TX_ACTIVE_OFF + NET_Q_TAIL);
                for _ in 0..1 + inp.u8() % 8 {
                    let f = frame(&mut inp, true);
                    let off = if inp.u8() % 8 == 0 { inp.u64() } else { u64::from(inp.u16() % 768) * NET_BUF };
                    let len = if inp.u8() % 8 == 0 { inp.u16() } else { f.len() as u16 };
                    if off % NET_BUF == 0 && off <= NET_TX_DATA_SIZE - NET_BUF {
                        win.set(NET_TX_DATA_OFF + off, &f[..f.len().min(NET_BUF as usize)]);
                    }
                    win.set(net_entry_offset(NET_TX_ACTIVE_OFF, t), &net_desc(off, len));
                    t = t.wrapping_add(1);
                }
                win.set16(NET_TX_ACTIVE_OFF + NET_Q_TAIL, t);
            }
            // a hostile (or just odd) index of the VMM, or the guest consuming
            3 => {
                let q = [
                    NET_RX_FREE_OFF + NET_Q_TAIL,
                    NET_TX_ACTIVE_OFF + NET_Q_TAIL,
                    NET_RX_ACTIVE_OFF + NET_Q_HEAD,
                    NET_TX_FREE_OFF + NET_Q_HEAD,
                    NET_TX_FREE_OFF + NET_Q_TAIL,
                ][usize::from(inp.u8() % 5)];
                let cur = win.w16(q);
                let v = if inp.bool() {
                    // consume all the other side put
                    win.w16(q ^ 2)
                } else {
                    inp.index16_near(cur)
                };
                win.set16(q, v);
            }
            // "signal me" words and the plug, as the VMM sets them
            4 => {
                let q = QUEUES[usize::from(inp.u8() % 4)];
                win.set(q + NET_Q_SIGNALLED, &u32::from(inp.bool()).to_le_bytes());
                win.set(HDR_PLUGGED, &u32::from(inp.u8() % 3 == 0).to_le_bytes());
            }
            // a frame from the tap to the guest, as net_main does it
            5 | 6 => {
                let f = frame(&mut inp, false);
                let keep = inp.u8() % 4 == 0;
                let mut got = None;
                run(&mut || got = s.rx_take(&mut win));
                let Some(b) = got else {
                    s.rx_dropped();
                    continue;
                };
                // the buffer: a whole one of the rx area
                assert!(b.offset % NET_BUF == 0 && b.offset <= NET_RX_DATA_SIZE - NET_BUF && b.data == NET_RX_DATA_OFF + b.offset);
                if keep {
                    s.rx_keep(b);
                    continue;
                }
                {
                    let mut a = audit.borrow_mut();
                    a.rx_buf = Some((b, f.clone()));
                    a.rx_written = false;
                }
                let before = s.counters().rx_frames;
                run(&mut || s.rx_give(&mut win, b, &f));
                let given = s.counters().rx_frames > before;
                let a = audit.borrow();
                assert_eq!(given, a.rx_written && a.rx_buf.is_none(), "a frame half given");
                if given {
                    assert!((14..=1514).contains(&f.len()) && net_frame_for(&f, MAC));
                }
                drop(a);
                audit.borrow_mut().rx_buf = None;
            }
            // the guest's frames out to the tap
            7 | 8 => {
                for _ in 0..1 + inp.u8() % 4 {
                    let mut r = None;
                    run(&mut || r = s.tx_next(&mut win, &mut out));
                    let Some(n) = r else { break };
                    assert!(audit.borrow().tx_checked, "a frame sent without the board looked at after its copy");
                    assert!((14..=1514).contains(&n), "a frame of {n} bytes sent");
                    assert!(ref_from_guest(&out[..n]), "a frame sent that is not the guest's: {:?}", &out[..n.min(42)]);
                }
            }
            // idle check, header, restart
            _ => match inp.u8() % 5 {
                0 => {
                    run(&mut || s.poke(&mut win));
                    let _ = (s.take_signal(), s.plugged(&win), s.vmm_drops(&win));
                }
                1 => {
                    let at = usize::from(inp.u8()) % HDR_SIZE;
                    let b = win.get(at as u64, 1)[0] ^ (inp.u8() | 1);
                    win.set(at as u64, &[b]);
                    // vm_id / incarnation changed, or magic, version, kind, window: no longer this VM's
                    let (h, orig) = (win.get(0, HDR_SIZE), &hdr_at_attach);
                    let same = h[..16] == orig[..16] && h[20..] == orig[20..];
                    let a = audit.borrow();
                    let live = win.board.get() == a.gen && !a.dead_seen;
                    drop(a);
                    assert_eq!(s.still_there(&win), same && live);
                }
                // F-SINK: DESTROY (the board says no VM), the window given again, or the word back
                3 => {
                    let g = audit.borrow().gen;
                    win.board.set(match inp.u8() % 3 {
                        0 => 0,
                        1 => ring_gen_next(g),
                        _ => g,
                    });
                    if win.board.get() != g {
                        assert!(!s.still_there(&win), "a window on the board under another generation is still served");
                    }
                }
                2 => win.set(0, &header(KIND_NET, 3, WINDOW_NO, 600, 2)),
                _ => {
                    if NetServer::attach(&win, WINDOW_NO, guest).is_some() {
                        s = attach(&win);
                        hdr_at_attach = win.get(0, HDR_SIZE);
                    }
                }
            },
        }
        if s.stopped().is_some() {
            audit.borrow_mut().stopped = true;
        }
    }
    let mem = std::mem::take(&mut *win.mem.borrow_mut());
    MEM.with(|m| *m.borrow_mut() = mem);
});
