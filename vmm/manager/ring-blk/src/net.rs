// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! R4 of gap 2.3 (docs/RING_CONTRACT_1110.md §2, §5): the network backend's side of a VM's network
//! window, in safe Rust over [`Window`], so it runs on a host against a `Vec<u8>` (the tests below).
//! `uno-ring-net` (src/net_main.rs) moves the frames between it and a tap device.
//!
//! The VMM of the cell is the sDDF net client and owns the buffers: it offers empty rx buffers in rx
//! free and filled tx buffers in tx active. This server consumes rx free and tx active, produces rx
//! active and tx free. It keeps its own copy of each index it alone writes (the two heads it consumes
//! at, the rx active tail; the tx free tail is written by the VMM too, once, see `tx_return`), reads
//! the VMM's two tails and two heads, copies a descriptor
//! out once and uses only what `uno_ring::net_desc_check` returns for that copy. The queue lengths and
//! room are `net_queued` / `net_room` (Kani: `net_queue_bounded`); an index that cannot be right stops
//! serving the window for good ([`NetHostile`]).
//!
//! A buffer named wrongly (offset outside the area or not aligned) is dropped and never handed back:
//! it is not one of the VMM's. A tx buffer whose length is no frame's goes back to tx free empty. A
//! frame whose source is not the guest's (`net_frame_is_from`: the VMM's V13 filter should have taken
//! it) is counted as foreign and not sent on; a frame from the tap that is not for the guest
//! (`net_frame_for`) is not given to it.
//!
//! Signals follow sDDF: a consumer that ran dry clears its queue's `consumer_signalled` word to ask for
//! a doorbell; a producer that finds it cleared after publishing sets it and rings.
//!
//! Gap 8.1, F-SINK: the window is the VM's only while the ring board has the generation the server
//! attached under (`Window::board`, `uno_ring::ring_live`; after DESTROY the service VM sees the shared
//! sink there, which late I/O of any backend may have filled with anything, a header included). A frame
//! of the guest is sent on only if the board still had it after the frame was copied out.
use crate::Window;
use uno_ring::{
    header_check, net_desc, net_desc_check, net_entry_offset, net_frame_for, net_frame_is_from, net_info, net_queued,
    net_room, ring_live, ring_owner, NetArea, NetBuf, NetRefuse, HDR_PLUGGED, HDR_SIZE, INFO_OFF, KIND_NET, NET_DESC_SIZE, NET_FRAME_MAX,
    NET_FRAME_MIN, NET_HDR_DROPPED, NET_HDR_DROPPED_IP, NET_HDR_DROPPED_MAC, NET_INFO_READY, NET_MTU, NET_Q_HEAD,
    NET_Q_SIGNALLED, NET_Q_TAIL, NET_RX_ACTIVE_OFF, NET_RX_FREE_OFF, NET_TX_ACTIVE_OFF, NET_TX_FREE_OFF,
};

/// An index of the VMM that cannot be right: the queue's producer claims more than the capacity
/// ahead of the consumer, or a consumer is ahead of what was put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetHostile {
    RxFreeTail(u16),
    RxActiveHead(u16),
    TxActiveTail(u16),
    TxFreeHead(u16),
}

/// What the server did, for the stats line and the stand's checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetCounters {
    /// Frames given to the guest, and their bytes.
    pub rx_frames: u64,
    pub rx_bytes: u64,
    /// Frames from the tap not for the guest (another destination), not given.
    pub rx_not_for: u64,
    /// Frames from the tap dropped for want of a free rx buffer of the VMM.
    pub rx_no_buffer: u64,
    /// Frames from the guest sent on, and their bytes.
    pub tx_frames: u64,
    pub tx_bytes: u64,
    /// Frames in the window whose source (MAC, ARP sender, IPv4 source) is not the guest's: never sent on.
    pub tx_foreign: u64,
    /// Descriptors refused: offset (not a buffer of the area: dropped), length (no frame: returned empty).
    pub refused_offset: u64,
    pub refused_len: u64,
    /// Doorbells the server asked for (the program rings once per pass).
    pub signals: u64,
}

/// The VMM's own counters in the window's header (its claims: diagnostics only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDrops {
    pub dropped: u32,
    pub mac: u32,
    pub ip: u32,
}

/// The guest's address as the controller says it (CREATE's guest_mac / guest_ip4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guest {
    pub mac: [u8; 6],
    pub ip4: [u8; 4],
}

/// The server of one VM's network window.
pub struct NetServer {
    window: u32,
    vm: (u64, u64),
    /// F-SINK: the window's attach generation on the ring board at start; `gone`: seen changed.
    gen: u32,
    gone: bool,
    guest: Guest,
    rx_free_head: u16,
    rx_active_tail: u16,
    tx_active_head: u16,
    /// An rx buffer taken and not filled yet (no frame was waiting).
    rx_spare: Option<NetBuf>,
    hostile: Option<NetHostile>,
    signal: bool,
    c: NetCounters,
}

/// The VM a window's header names, if it is a network header for `window` (not proof that the window
/// is that VM's: a window with no VM shows the sink, whose bytes may be anything; the ring board says).
pub fn net_owner<W: Window>(win: &W, window: u32) -> Option<(u64, u64)> {
    let mut h = [0u8; HDR_SIZE];
    win.read(0, &mut h);
    header_check(&h, KIND_NET, window)
}

impl NetServer {
    /// Serve `window` if the ring board has it as a VM's (a non-zero generation, the same before and
    /// after the copies taken here) and it has a network header for it (else `None`: nothing is
    /// written into it).
    pub fn attach<W: Window>(win: &W, window: u32, guest: Guest) -> Option<Self> {
        let before = win.board();
        win.fence_acquire();
        let mut h = [0u8; HDR_SIZE];
        win.read(0, &mut h);
        let rx_free_head = win.load_u16(NET_RX_FREE_OFF + NET_Q_HEAD);
        let rx_active_tail = win.load_u16(NET_RX_ACTIVE_OFF + NET_Q_TAIL);
        let tx_active_head = win.load_u16(NET_TX_ACTIVE_OFF + NET_Q_HEAD);
        win.fence_acquire();
        let o = ring_owner(&h, KIND_NET, window, before, win.board())?;
        Some(NetServer {
            window,
            vm: (o.vm_id, o.incarnation),
            gen: o.gen,
            gone: false,
            guest,
            rx_free_head,
            rx_active_tail,
            tx_active_head,
            rx_spare: None,
            hostile: None,
            signal: false,
            c: NetCounters::default(),
        })
    }

    /// Say the window is served: MTU and this end's MAC, `ready` last. The VMM reads it once at its
    /// start, which comes after this (the controller resumes the VM only when the backend is ready).
    pub fn publish_info<W: Window>(&self, win: &mut W, mac: [u8; 6]) {
        win.write(INFO_OFF, &net_info(NET_MTU, mac));
        win.fence_release();
        win.store_u32(INFO_OFF + NET_INFO_READY, 1);
    }

    pub fn vm(&self) -> (u64, u64) {
        self.vm
    }

    pub fn window(&self) -> u32 {
        self.window
    }

    pub fn counters(&self) -> NetCounters {
        self.c
    }

    pub fn stopped(&self) -> Option<NetHostile> {
        self.hostile
    }

    /// The window is still this server's: the ring board has its generation (F-SINK) and the header
    /// still names its VM. Once not, never again.
    pub fn still_there<W: Window>(&self, win: &W) -> bool {
        let header = net_owner(win, self.window);
        win.fence_acquire();
        !self.gone && ring_live(self.gen, win.board()) && header == Some(self.vm)
    }

    /// The window's attach generation on the ring board when the server attached.
    pub fn gen(&self) -> u32 {
        self.gen
    }

    /// Nothing more is done in the window: an index was hostile, or the window went (F-SINK).
    fn idle(&self) -> bool {
        self.hostile.is_some() || self.gone
    }

    /// The VMM has plugged the queues (PAUSE): it takes no frame and gives none.
    pub fn plugged<W: Window>(&self, win: &W) -> bool {
        win.load_u32(HDR_PLUGGED) != 0
    }

    pub fn vmm_drops<W: Window>(&self, win: &W) -> VmmDrops {
        VmmDrops {
            dropped: win.load_u32(NET_HDR_DROPPED),
            mac: win.load_u32(NET_HDR_DROPPED_MAC),
            ip: win.load_u32(NET_HDR_DROPPED_IP),
        }
    }

    /// A doorbell is owed (since the last call).
    pub fn take_signal(&mut self) -> bool {
        core::mem::take(&mut self.signal)
    }

    fn stop(&mut self, h: NetHostile) -> Option<NetBuf> {
        self.hostile.get_or_insert(h);
        None
    }

    /// An empty rx buffer of the VMM, to read a frame from the tap into: the spare first. `None`: none
    /// (rx free is empty: the VMM is asked to signal when it returns one), or the window is not served.
    pub fn rx_take<W: Window>(&mut self, win: &mut W) -> Option<NetBuf> {
        if self.idle() {
            return None;
        }
        if let Some(b) = self.rx_spare.take() {
            return Some(b);
        }
        let mut asked = false;
        loop {
            let tail = win.load_u16(NET_RX_FREE_OFF + NET_Q_TAIL);
            let Some(n) = net_queued(self.rx_free_head, tail) else {
                return self.stop(NetHostile::RxFreeTail(tail));
            };
            if n == 0 {
                if asked {
                    return None;
                }
                // ask for a signal, then look once more (the VMM may have put one in between)
                win.store_u32(NET_RX_FREE_OFF + NET_Q_SIGNALLED, 0);
                win.fence_full();
                asked = true;
                continue;
            }
            win.fence_acquire();
            if asked {
                win.store_u32(NET_RX_FREE_OFF + NET_Q_SIGNALLED, 1);
            }
            let mut raw = [0u8; NET_DESC_SIZE];
            win.read(net_entry_offset(NET_RX_FREE_OFF, self.rx_free_head), &mut raw);
            self.rx_free_head = self.rx_free_head.wrapping_add(1);
            win.store_u16(NET_RX_FREE_OFF + NET_Q_HEAD, self.rx_free_head);
            match net_desc_check(&raw, NetArea::Rx, false) {
                Ok(b) => return Some(b),
                Err(_) => self.c.refused_offset += 1, // not a buffer of the VMM's: dropped
            }
        }
    }

    /// The rx buffer `b` (from [`Self::rx_take`]) was not used: kept for the next frame.
    pub fn rx_keep(&mut self, b: NetBuf) {
        self.rx_spare = Some(b);
    }

    /// Give `frame` (read from the tap) to the guest in buffer `b`. A frame that is no Ethernet frame
    /// of the link or not for the guest is not given; `b` is kept either way when unused.
    pub fn rx_give<W: Window>(&mut self, win: &mut W, b: NetBuf, frame: &[u8]) {
        if self.idle() {
            self.rx_spare = Some(b);
            return;
        }
        let len = frame.len() as u32;
        if !(NET_FRAME_MIN..=NET_FRAME_MAX).contains(&len) || !net_frame_for(frame, self.guest.mac) {
            self.c.rx_not_for += 1;
            self.rx_spare = Some(b);
            return;
        }
        let head = win.load_u16(NET_RX_ACTIVE_OFF + NET_Q_HEAD);
        match net_room(head, self.rx_active_tail) {
            None => {
                self.rx_spare = Some(b);
                self.stop(NetHostile::RxActiveHead(head));
                return;
            }
            Some(0) => {
                // cannot happen with the VMM's 512 buffers in a queue of 512; the frame is dropped
                self.c.rx_no_buffer += 1;
                self.rx_spare = Some(b);
                return;
            }
            Some(_) => {}
        }
        win.write(b.data, frame);
        win.write(net_entry_offset(NET_RX_ACTIVE_OFF, self.rx_active_tail), &net_desc(b.offset, len as u16));
        win.fence_release();
        self.rx_active_tail = self.rx_active_tail.wrapping_add(1);
        win.store_u16(NET_RX_ACTIVE_OFF + NET_Q_TAIL, self.rx_active_tail);
        self.c.rx_frames += 1;
        self.c.rx_bytes += u64::from(len);
        self.signal_if_asked(win, NET_RX_ACTIVE_OFF);
    }

    /// A frame came from the tap with no rx buffer to put it in.
    pub fn rx_dropped(&mut self) {
        self.c.rx_no_buffer += 1;
    }

    /// The guest's next frame from tx active, copied into `out`: its length. `None`: tx active is empty
    /// (the VMM is asked to signal when it puts one) or the window is not served. Buffers go back to
    /// tx free at once (the frame is copied); foreign frames are counted and skipped.
    pub fn tx_next<W: Window>(&mut self, win: &mut W, out: &mut [u8; uno_ring::NET_BUF as usize]) -> Option<usize> {
        let mut asked = false;
        while !self.idle() {
            let tail = win.load_u16(NET_TX_ACTIVE_OFF + NET_Q_TAIL);
            let Some(n) = net_queued(self.tx_active_head, tail) else {
                self.stop(NetHostile::TxActiveTail(tail));
                break;
            };
            if n == 0 {
                if asked {
                    break;
                }
                win.store_u32(NET_TX_ACTIVE_OFF + NET_Q_SIGNALLED, 0);
                win.fence_full();
                asked = true;
                continue;
            }
            win.fence_acquire();
            if asked {
                win.store_u32(NET_TX_ACTIVE_OFF + NET_Q_SIGNALLED, 1);
                asked = false;
            }
            let mut raw = [0u8; NET_DESC_SIZE];
            win.read(net_entry_offset(NET_TX_ACTIVE_OFF, self.tx_active_head), &mut raw);
            self.tx_active_head = self.tx_active_head.wrapping_add(1);
            win.store_u16(NET_TX_ACTIVE_OFF + NET_Q_HEAD, self.tx_active_head);
            let b = match net_desc_check(&raw, NetArea::Tx, true) {
                Ok(b) => b,
                Err(NetRefuse::Offset) => {
                    self.c.refused_offset += 1;
                    continue;
                }
                Err(NetRefuse::Len) => {
                    self.c.refused_len += 1;
                    let off = u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]);
                    self.tx_return(win, off);
                    continue;
                }
            };
            let len = usize::from(b.len);
            win.read(b.data, &mut out[..len]);
            // F-SINK: the descriptor and the frame were the guest's only if the window is still the
            // VM's now (after DESTROY they may be the sink's: anything any backend's late I/O put there)
            win.fence_acquire();
            if !ring_live(self.gen, win.board()) {
                self.gone = true;
                break;
            }
            self.tx_return(win, b.offset);
            if !net_frame_is_from(&out[..len], self.guest.mac, self.guest.ip4) {
                self.c.tx_foreign += 1;
                continue;
            }
            self.c.tx_frames += 1;
            self.c.tx_bytes += len as u64;
            return Some(len);
        }
        None
    }

    /// Buffer `offset` (checked: a buffer of the tx area) back to tx free, empty. The tail of tx free
    /// is the one index both sides write: the VMM once, offering its buffers at its start (after this
    /// server attached), this server afterwards. So it is read from the window each time; whatever a
    /// hostile VMM puts there, the entry written is one of the queue's (`net_entry_offset`).
    fn tx_return<W: Window>(&mut self, win: &mut W, offset: u64) {
        let head = win.load_u16(NET_TX_FREE_OFF + NET_Q_HEAD);
        let tail = win.load_u16(NET_TX_FREE_OFF + NET_Q_TAIL);
        match net_room(head, tail) {
            None => {
                self.stop(NetHostile::TxFreeHead(head));
                return;
            }
            Some(0) => return, // only a VMM handing a buffer twice fills it: that buffer is dropped
            Some(_) => {}
        }
        win.write(net_entry_offset(NET_TX_FREE_OFF, tail), &net_desc(offset, 0));
        win.fence_release();
        win.store_u16(NET_TX_FREE_OFF + NET_Q_TAIL, tail.wrapping_add(1));
        self.signal_if_asked(win, NET_TX_FREE_OFF);
    }

    /// After publishing into `queue`: the VMM asked for a doorbell there (its `consumer_signalled` is 0).
    fn signal_if_asked<W: Window>(&mut self, win: &mut W, queue: u64) {
        win.fence_full();
        if win.load_u32(queue + NET_Q_SIGNALLED) == 0 {
            win.store_u32(queue + NET_Q_SIGNALLED, 1);
            self.signal = true;
            self.c.signals += 1;
        }
    }

    /// The idle check: frames for the guest are waiting in rx active and the VMM asked for a doorbell
    /// (it may have stopped early: libvmm takes a bounded number per call), or it waits for tx buffers.
    pub fn poke<W: Window>(&mut self, win: &mut W) {
        if self.idle() {
            return;
        }
        let head = win.load_u16(NET_RX_ACTIVE_OFF + NET_Q_HEAD);
        if net_queued(head, self.rx_active_tail).is_some_and(|n| n > 0) {
            self.signal_if_asked(win, NET_RX_ACTIVE_OFF);
        }
    }
}

/// MMDS (gap 2.4, docs/B1_MMDS.md §5): is this frame of the guest (already checked to come from it)
/// for the metadata service at `ip`? IPv4 to `ip` (sent to whatever MAC: the guest routes it through
/// its gateway) gets `mac` as its destination, the MMDS interface's, so that interface's stack takes
/// it; ARP for `ip` (Ethernet/IPv4, request or reply) goes there as it is. Everything else: false, the
/// frame is left alone. Which VM asks is the window the frame came through, not an address: the
/// caller writes a diverted frame to that VM's own MMDS interface only.
pub fn mmds_divert(frame: &mut [u8], ip: [u8; 4], mac: [u8; 6]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    match u16::from_be_bytes([frame[12], frame[13]]) {
        0x0800 => {
            // IPv4: version 4, the destination at bytes 16..20 of the header
            if frame.len() < 34 || frame[14] >> 4 != 4 || frame[30..34] != ip {
                return false;
            }
            frame[0..6].copy_from_slice(&mac);
            true
        }
        // ARP: htype 1, ptype IPv4, hlen 6, plen 4; the target protocol address at bytes 24..28
        0x0806 => frame.len() >= 42 && frame[14..20] == [0, 1, 8, 0, 6, 4] && frame[38..42] == ip,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uno_ring::{header, NET_BUF, NET_BUFFERS, NET_QUEUE_CAP, NET_RX_DATA_OFF, NET_TX_DATA_OFF, WINDOW};

    /// The window's bytes and its word on the ring board.
    struct FakeWindow(Vec<u8>, u32);

    impl Window for FakeWindow {
        fn read(&self, off: u64, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0[off as usize..off as usize + buf.len()]);
        }
        fn write(&mut self, off: u64, buf: &[u8]) {
            self.0[off as usize..off as usize + buf.len()].copy_from_slice(buf);
        }
        fn fence_acquire(&self) {}
        fn fence_release(&self) {}
        fn board(&self) -> u32 {
            self.1
        }
    }

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 7];
    const IP: [u8; 4] = [10, 77, 0, 2];
    const GUEST: Guest = Guest { mac: MAC, ip4: IP };

    /// The VMM's side, as cell_net.c + libvmm do it: all buffers offered, both "signal me" words cleared.
    struct Vmm {
        rx_free_tail: u16,
        rx_active_head: u16,
        tx_active_tail: u16,
        tx_free_head: u16,
    }

    impl Vmm {
        fn init(w: &mut FakeWindow) -> Vmm {
            let mut v = Vmm { rx_free_tail: 0, rx_active_head: 0, tx_active_tail: 0, tx_free_head: 0 };
            for i in 0..NET_BUFFERS {
                v.put(w, NET_RX_FREE_OFF, u64::from(i) * NET_BUF, 0);
                w.write(net_entry_offset(NET_TX_FREE_OFF, i as u16), &net_desc(u64::from(i) * NET_BUF, 0));
            }
            w.store_u16(NET_TX_FREE_OFF + NET_Q_TAIL, NET_BUFFERS as u16);
            w.store_u32(NET_RX_FREE_OFF + NET_Q_SIGNALLED, 1);
            v
        }
        fn put(&mut self, w: &mut FakeWindow, q: u64, off: u64, len: u16) {
            let tail = if q == NET_RX_FREE_OFF { &mut self.rx_free_tail } else { &mut self.tx_active_tail };
            w.write(net_entry_offset(q, *tail), &net_desc(off, len));
            *tail = tail.wrapping_add(1);
            w.store_u16(q + NET_Q_TAIL, *tail);
        }
        /// The guest sends `frame` in tx buffer `off` (taken from tx free).
        fn send(&mut self, w: &mut FakeWindow, frame: &[u8]) {
            let mut raw = [0u8; 16];
            w.read(net_entry_offset(NET_TX_FREE_OFF, self.tx_free_head), &mut raw);
            self.tx_free_head = self.tx_free_head.wrapping_add(1);
            w.store_u16(NET_TX_FREE_OFF + NET_Q_HEAD, self.tx_free_head);
            let off = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            w.write(NET_TX_DATA_OFF + off, frame);
            self.put(w, NET_TX_ACTIVE_OFF, off, frame.len() as u16);
        }
        /// What the backend gave: (offset, len) of each, buffers back to rx free.
        fn receive(&mut self, w: &mut FakeWindow) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            while self.rx_active_head != w.load_u16(NET_RX_ACTIVE_OFF + NET_Q_TAIL) {
                let mut raw = [0u8; 16];
                w.read(net_entry_offset(NET_RX_ACTIVE_OFF, self.rx_active_head), &mut raw);
                self.rx_active_head = self.rx_active_head.wrapping_add(1);
                w.store_u16(NET_RX_ACTIVE_OFF + NET_Q_HEAD, self.rx_active_head);
                let off = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let len = u16::from_le_bytes([raw[8], raw[9]]) as usize;
                let mut f = vec![0; len];
                w.read(NET_RX_DATA_OFF + off, &mut f);
                out.push(f);
                self.put(w, NET_RX_FREE_OFF, off, 0);
            }
            out
        }
    }

    fn window() -> FakeWindow {
        let mut w = FakeWindow(vec![0; WINDOW as usize], 17);
        w.write(0, &header(KIND_NET, 3, 8, 600, 2));
        w
    }

    fn ip_frame(dst: [u8; 6], src: [u8; 6], ip: [u8; 4], n: usize) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x08, 0x00]);
        let mut h = [0u8; 20];
        h[0] = 0x45;
        h[12..16].copy_from_slice(&ip);
        f.extend_from_slice(&h);
        f.resize(14 + 20 + n, 0xab);
        f
    }

    #[test]
    fn attach_publish_and_header() {
        let mut w = window();
        assert!(NetServer::attach(&w, 9, GUEST).is_none());
        let s = NetServer::attach(&w, 8, GUEST).unwrap();
        assert_eq!(s.vm(), (600, 2));
        s.publish_info(&mut w, [2, 0, 0, 0, 0, 1]);
        assert_eq!(w.load_u32(INFO_OFF + NET_INFO_READY), 1);
        assert!(s.still_there(&w));
        w.write(0, &[0; 40]);
        assert!(!s.still_there(&w));
    }

    /// F-SINK: a sunk window (board 0) with a perfect network header is not attached to; a frame the
    /// guest queued is not sent on once the board says the window went, even with the header intact.
    #[test]
    fn the_board_decides() {
        let mut w = window();
        w.1 = 0;
        assert!(NetServer::attach(&w, 8, GUEST).is_none());
        w.1 = 17;
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        assert_eq!(s.gen(), 17);
        let mut v = Vmm::init(&mut w);
        v.send(&mut w, &ip_frame([2, 0, 0, 0, 0, 1], MAC, IP, 100));
        w.1 = 0; // DESTROY
        let mut out = [0u8; NET_BUF as usize];
        assert_eq!(s.tx_next(&mut w, &mut out), None);
        assert!(!s.still_there(&w));
        w.1 = 17; // even the same word back does not revive it
        assert!(!s.still_there(&w));
        assert_eq!(s.counters().tx_frames, 0);
        assert!(s.rx_take(&mut w).is_none());
    }

    #[test]
    fn frames_both_ways() {
        let mut w = window();
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        let mut v = Vmm::init(&mut w);
        // tap -> guest, 600 frames (more than the buffers: they go round)
        for k in 0..600usize {
            let b = s.rx_take(&mut w).expect("a free rx buffer");
            let f = ip_frame(MAC, [2, 0, 0, 0, 0, 1], [10, 77, 0, 1], k % 1400);
            s.rx_give(&mut w, b, &f);
            if k % 100 == 99 {
                let got = v.receive(&mut w);
                assert_eq!(got.len(), 100);
                assert_eq!(got[3].len(), 14 + 20 + (k - 96) % 1400);
            }
        }
        assert_eq!(s.counters().rx_frames, 600);
        // not for the guest: not given, buffer kept
        let b = s.rx_take(&mut w).unwrap();
        s.rx_give(&mut w, b, &ip_frame([2, 0, 0, 0, 0, 9], [2, 0, 0, 0, 0, 1], [10, 77, 0, 1], 10));
        assert_eq!(s.counters().rx_not_for, 1);
        assert_eq!(s.rx_take(&mut w), Some(b));
        s.rx_keep(b);
        // guest -> tap, 700 frames (buffers go back to tx free and round)
        let mut out = [0u8; NET_BUF as usize];
        for k in 0..700usize {
            v.send(&mut w, &ip_frame([0xff; 6], MAC, IP, k % 1000));
            assert_eq!(s.tx_next(&mut w, &mut out), Some(14 + 20 + k % 1000));
            assert_eq!(&out[6..12], &MAC);
        }
        assert_eq!(s.tx_next(&mut w, &mut out), None);
        assert_eq!(s.counters().tx_frames, 700);
        assert!(s.stopped().is_none());
    }

    #[test]
    fn foreign_and_refused() {
        let mut w = window();
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        let mut v = Vmm::init(&mut w);
        let mut out = [0u8; NET_BUF as usize];
        v.send(&mut w, &ip_frame([0xff; 6], [2, 0, 0, 0, 0, 66], IP, 10)); // forged MAC
        v.send(&mut w, &ip_frame([0xff; 6], MAC, [10, 77, 0, 99], 10)); // forged IP
        assert_eq!(s.tx_next(&mut w, &mut out), None);
        assert_eq!(s.counters().tx_foreign, 2);
        // a descriptor outside the area, one with a length of no frame (two buffers taken from tx free)
        v.tx_free_head = v.tx_free_head.wrapping_add(2);
        w.store_u16(NET_TX_FREE_OFF + NET_Q_HEAD, v.tx_free_head);
        v.put(&mut w, NET_TX_ACTIVE_OFF, uno_ring::NET_TX_DATA_SIZE, 60);
        v.put(&mut w, NET_TX_ACTIVE_OFF, 4096, 9);
        let free_tail = w.load_u16(NET_TX_FREE_OFF + NET_Q_TAIL);
        assert_eq!(s.tx_next(&mut w, &mut out), None);
        assert_eq!((s.counters().refused_offset, s.counters().refused_len), (1, 1));
        // the bad-length one went back, the bad-offset one did not
        assert_eq!(w.load_u16(NET_TX_FREE_OFF + NET_Q_TAIL), free_tail.wrapping_add(1));
        // an rx free entry outside the area is skipped
        let mut w = window();
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        let mut v = Vmm { rx_free_tail: 0, rx_active_head: 0, tx_active_tail: 0, tx_free_head: 0 };
        v.put(&mut w, NET_RX_FREE_OFF, 7, 0);
        v.put(&mut w, NET_RX_FREE_OFF, 2048, 0);
        assert_eq!(s.rx_take(&mut w).map(|b| b.offset), Some(2048));
        assert_eq!(s.counters().refused_offset, 1);
    }

    #[test]
    fn hostile_indices_stop() {
        let mut w = window();
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        w.store_u16(NET_TX_ACTIVE_OFF + NET_Q_TAIL, NET_QUEUE_CAP as u16 + 1);
        let mut out = [0u8; NET_BUF as usize];
        assert_eq!(s.tx_next(&mut w, &mut out), None);
        assert_eq!(s.stopped(), Some(NetHostile::TxActiveTail(513)));
        assert!(s.rx_take(&mut w).is_none());
        let mut w = window();
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        let _v = Vmm::init(&mut w);
        let b = s.rx_take(&mut w).unwrap();
        w.store_u16(NET_RX_ACTIVE_OFF + NET_Q_HEAD, 3); // ahead of what was put
        s.rx_give(&mut w, b, &ip_frame(MAC, [2, 0, 0, 0, 0, 1], [10, 77, 0, 1], 10));
        assert_eq!(s.stopped(), Some(NetHostile::RxActiveHead(3)));
    }

    #[test]
    fn signals() {
        let mut w = window();
        let mut s = NetServer::attach(&w, 8, GUEST).unwrap();
        let mut v = Vmm::init(&mut w);
        // the VMM asks for a doorbell on rx active: one when a frame is given
        w.store_u32(NET_RX_ACTIVE_OFF + NET_Q_SIGNALLED, 0);
        let b = s.rx_take(&mut w).unwrap();
        s.rx_give(&mut w, b, &ip_frame(MAC, [2, 0, 0, 0, 0, 1], [10, 77, 0, 1], 10));
        assert!(s.take_signal());
        assert_eq!(w.load_u32(NET_RX_ACTIVE_OFF + NET_Q_SIGNALLED), 1);
        let b = s.rx_take(&mut w).unwrap();
        s.rx_give(&mut w, b, &ip_frame(MAC, [2, 0, 0, 0, 0, 1], [10, 77, 0, 1], 10));
        assert!(!s.take_signal());
        // the VMM stopped early with frames left and asked again: the idle poke rings
        w.store_u32(NET_RX_ACTIVE_OFF + NET_Q_SIGNALLED, 0);
        s.poke(&mut w);
        assert!(s.take_signal());
        v.receive(&mut w);
        // a drained tx active leaves the "signal me" word cleared for the VMM
        let mut out = [0u8; NET_BUF as usize];
        assert_eq!(s.tx_next(&mut w, &mut out), None);
        assert_eq!(w.load_u32(NET_TX_ACTIVE_OFF + NET_Q_SIGNALLED), 0);
    }

    #[test]
    fn mmds_divert_frames() {
        const MMDS: [u8; 4] = [169, 254, 169, 254];
        const TO: [u8; 6] = [2, 0x6d, 0x6d, 0x64, 0x73, 0];
        let gw = [2, 0, 0, 0, 0, 1];
        // IPv4 to the MMDS through the gateway: diverted, its destination MAC the MMDS interface's
        let mut f = ip_frame(gw, MAC, IP, 10);
        f[30..34].copy_from_slice(&MMDS);
        let rest = f[6..].to_vec();
        assert!(mmds_divert(&mut f, MMDS, TO));
        assert_eq!(f[0..6], TO);
        assert_eq!(f[6..], rest[..]);
        // IPv4 elsewhere, another version, too short: left alone
        let mut f = ip_frame(gw, MAC, IP, 10);
        f[30..34].copy_from_slice(&[10, 77, 0, 1]);
        assert!(!mmds_divert(&mut f, MMDS, TO));
        assert_eq!(f[0..6], gw);
        let mut f6 = ip_frame(gw, MAC, IP, 10);
        f6[30..34].copy_from_slice(&MMDS);
        f6[14] = 0x65;
        assert!(!mmds_divert(&mut f6, MMDS, TO));
        let mut short = ip_frame(gw, MAC, IP, 0)[..33].to_vec();
        assert!(!mmds_divert(&mut short, MMDS, TO));
        assert!(!mmds_divert(&mut [0u8; 13], MMDS, TO));
        // ARP: a request (broadcast) or a reply for the MMDS address goes as it is; for another, not
        let arp = |tpa: [u8; 4], hdr: [u8; 6]| {
            let mut a = vec![0xff; 6];
            a.extend_from_slice(&MAC);
            a.extend_from_slice(&[0x08, 0x06]);
            a.extend_from_slice(&hdr);
            a.extend_from_slice(&[0, 1]);
            a.extend_from_slice(&MAC);
            a.extend_from_slice(&IP);
            a.extend_from_slice(&[0; 6]);
            a.extend_from_slice(&tpa);
            a
        };
        let mut a = arp(MMDS, [0, 1, 8, 0, 6, 4]);
        let before = a.clone();
        assert!(mmds_divert(&mut a, MMDS, TO));
        assert_eq!(a, before);
        assert!(!mmds_divert(&mut arp([10, 77, 0, 1], [0, 1, 8, 0, 6, 4]), MMDS, TO));
        assert!(!mmds_divert(&mut arp(MMDS, [0, 6, 8, 0, 6, 4]), MMDS, TO));
        assert!(!mmds_divert(&mut arp(MMDS, [0, 1, 8, 0, 6, 4])[..41].to_vec(), MMDS, TO));
        // another EtherType (IPv6, VLAN): left alone
        let mut v6 = ip_frame(gw, MAC, IP, 10);
        v6[12..14].copy_from_slice(&[0x86, 0xdd]);
        v6[30..34].copy_from_slice(&MMDS);
        assert!(!mmds_divert(&mut v6, MMDS, TO));
    }
}
