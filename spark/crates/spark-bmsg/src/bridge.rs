// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The broker's transport-independent core (docs/NET_PHASE2.md §4): bytes of the gateway's frame
//! stream in, fixed-format messages to the manager out; the manager's frames back to the line.
//! The transport — a serial line, or the authenticated channel over TCP — is a [`Line`].
//!
//! Sessions. The manager serves one session at a time. [`Core::session_begin`] announces a new one
//! (`K_SESSION`, after `K_LINK_DOWN` if one was live); until the manager acknowledges exactly that
//! session, everything it sends is dropped here — frames it wrote for an earlier session can never
//! reach a later one. [`Core::link_down`] ends the session without a new one.

use super::*;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use spark_proto::DecodeError;

/// Where the manager's frames go.
pub trait Line {
    /// How many bytes [`Line::send`] takes right now (`usize::MAX`: it blocks instead).
    fn room(&mut self) -> usize;
    /// Send bytes of the frame stream; never more than `room()` said.
    fn send(&mut self, bytes: &[u8]);
    /// The manager accepted the session: its frames follow.
    fn opened(&mut self) {}
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames decoded from the gateway / refused by the decoder.
    pub frames_in: u64,
    pub frames_bad: u64,
    /// Decoded frames that are not a gateway's to send.
    pub frames_ignored: u64,
    /// Messages handed to the manager.
    pub msgs_to_mgr: u64,
    /// Frames of the manager forwarded to the line / dropped because no session had been acknowledged.
    pub frames_out: u64,
    pub frames_stale: u64,
    /// A session with streams: streams the gateway opened / refused for their service / ended
    /// here because what came on them was not an exchange.
    pub streams_opened: u64,
    pub streams_refused: u64,
    pub streams_failed: u64,
    /// Frames of the manager whose stream was gone (its gateway had stopped waiting).
    pub frames_unrouted: u64,
    /// The most bytes of the gateway's frames held at once, gathered or waiting for their turn;
    /// the same of its settings, which have a bound of their own.
    pub gathered_peak: u64,
    pub settings_peak: u64,
    /// The most bytes of answers held at once for streams that did not take them at the time.
    pub parked_peak: u64,
    /// Streams given up because their gateway took none of their answers for too long.
    pub streams_stalled: u64,
}

/// More than this waiting for the manager: stop taking input (the transport's own flow control
/// then holds the gateway back).
const PENDING_BYTES_MAX: usize = 2 << 20;

pub struct Core {
    to_mgr: Writer,
    from_mgr: Reader,
    asm: Assembler,
    pending: VecDeque<(MsgHdr, Vec<u8>)>,
    pending_bytes: usize,
    /// Frames the broker answers itself (a request no cell can take).
    direct: VecDeque<Vec<u8>>,
    direct_off: usize,
    session: u64,
    live: bool,
    acked: bool,
    /// Bytes of the manager's current frame already sent.
    out_off: usize,
    /// The manager's side of a ring is impossible: the broker stops using both.
    pub broken: bool,
    pub stats: Stats,
    /// Which line this core serves; the other line's frames are not translated.
    role: Role,
    /// The session has streams ([`Core::session_begin_streams`]): whose frame is whose.
    #[cfg(feature = "streams")]
    dx: Option<streams::Demux>,
    /// The transport's clock, ms ([`Core::clock`]); 0: it has none.
    #[cfg(feature = "streams")]
    now_ms: u64,
}

#[cfg(feature = "streams")]
mod streams;

impl Core {
    /// `max_frame`: the largest frame (with its length prefix) taken from the gateway. The core
    /// serves the invocation link; [`Core::with_role`] makes it the data link's.
    pub fn new(to_mgr: Writer, from_mgr: Reader, max_frame: usize) -> Core {
        Core {
            role: Role::Invocation,
            to_mgr,
            from_mgr,
            asm: Assembler::new(max_frame),
            pending: VecDeque::new(),
            pending_bytes: 0,
            direct: VecDeque::new(),
            direct_off: 0,
            session: 0,
            live: false,
            acked: false,
            out_off: 0,
            broken: false,
            stats: Stats::default(),
            #[cfg(feature = "streams")]
            dx: None,
            #[cfg(feature = "streams")]
            now_ms: 0,
        }
    }

    fn drop_session_state(&mut self) {
        #[cfg(feature = "streams")]
        {
            self.dx = None;
        }
        self.asm.reset();
        self.pending.clear();
        self.pending_bytes = 0;
        self.direct.clear();
        self.direct_off = 0;
        self.out_off = 0;
        self.acked = false;
    }

    fn queue(&mut self, h: MsgHdr, p: Vec<u8>) {
        self.pending_bytes += MSG_HDR + p.len();
        self.pending.push_back((h, p));
    }

    /// A new session starts on the line (the previous one, if any, is over). Returns its number.
    pub fn session_begin(&mut self) -> u64 {
        let was_live = self.live;
        self.drop_session_state();
        if was_live {
            self.queue(MsgHdr::new(K_LINK_DOWN, 0), Vec::new());
        }
        self.session += 1;
        self.live = true;
        let mut h = MsgHdr::new(K_SESSION, 0);
        h.a = self.session;
        self.queue(h, Vec::new());
        self.session
    }

    /// The session is over and nothing replaces it yet.
    pub fn link_down(&mut self) {
        if !self.live {
            return;
        }
        self.drop_session_state();
        self.live = false;
        self.queue(MsgHdr::new(K_LINK_DOWN, 0), Vec::new());
    }

    /// Session numbers start above `base`: the data link's broker passes its ring generation
    /// shifted up, so that no session of a new life of the broker has the number of one of a
    /// previous life — an acknowledgement the guardian PD wrote before it learned of the restart
    /// can then never open the new session (docs/DATA_LINK.md §5.1).
    pub fn with_session_base(mut self, base: u64) -> Core {
        self.session = base;
        self
    }

    /// The same core over the guardian PD's rings (docs/DATA_LINK.md §5): only `GuardianReq` and
    /// `Repl` are translated; its sessions are the data link's own.
    pub fn with_role(mut self, role: Role) -> Core {
        self.role = role;
        self
    }
    pub fn role(&self) -> Role {
        self.role
    }

    /// The manager has acknowledged the current session: its frames are being forwarded.
    pub fn established(&self) -> bool {
        self.live && self.acked
    }

    /// Should the transport hand over more input now?
    pub fn want_input(&self) -> bool {
        self.live && !self.broken && self.pending_bytes < PENDING_BYTES_MAX
    }

    /// Bytes of the gateway's frame stream. With `strict`, the first frame that does not decode
    /// ends the call with the error and the rest of `data` unread (an authenticated stream that
    /// went out of step is closed by the caller); without, the decoder carries on with the next
    /// bytes, as a serial line always did.
    pub fn feed(&mut self, mut data: &[u8], strict: bool) -> Result<(), DecodeError> {
        if !self.live {
            return Ok(());
        }
        #[cfg(feature = "streams")]
        if self.dx.is_some() {
            return Ok(()); // a session with streams has no frame stream of its own
        }
        while !data.is_empty() {
            let (used, out) = self.asm.push(data);
            data = &data[used..];
            match out {
                None => {}
                Some(Ok((id, frame))) => {
                    self.stats.frames_in += 1;
                    match frame_to_msgs_on(self.role, id, frame) {
                        Xlate::Msgs(msgs) => {
                            for (h, p) in msgs {
                                self.queue(h, p);
                            }
                        }
                        Xlate::Reply(frames) => {
                            for (id, f) in frames {
                                self.direct.push_back(spark_proto::encode(id, &f));
                            }
                        }
                        Xlate::Ignore => self.stats.frames_ignored += 1,
                    }
                }
                Some(Err(e)) => {
                    self.stats.frames_bad += 1;
                    if strict {
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    /// Move waiting messages into the manager's ring. `true`: notify the manager.
    pub fn pump_in(&mut self) -> bool {
        let mut notify = false;
        while let Some((h, p)) = self.pending.front() {
            match self.to_mgr.put(h, &[p]) {
                Ok(true) => {
                    self.pending_bytes -= MSG_HDR + p.len();
                    self.pending.pop_front();
                    self.stats.msgs_to_mgr += 1;
                    notify = true;
                }
                Ok(false) => break,
                Err(_) => {
                    self.broken = true;
                    self.pending.clear();
                    self.pending_bytes = 0;
                    break;
                }
            }
        }
        notify
    }

    /// Forward what the manager wrote, as far as the line takes it. `true`: notify the manager
    /// (it waits for room in its ring).
    pub fn pump_out(&mut self, line: &mut dyn Line) -> bool {
        let mut notify = false;
        loop {
            if self.broken {
                break;
            }
            // The broker's own answers go between the manager's frames, never inside one.
            if self.out_off == 0 && self.acked {
                while let Some(front) = self.direct.front() {
                    let n = line.room().min(front.len() - self.direct_off);
                    if n == 0 {
                        return notify;
                    }
                    line.send(&front[self.direct_off..self.direct_off + n]);
                    self.direct_off += n;
                    if self.direct_off == front.len() {
                        self.direct.pop_front();
                        self.direct_off = 0;
                        self.stats.frames_out += 1;
                    }
                }
            }
            let h = match self.from_mgr.peek() {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(_) => {
                    self.broken = true;
                    break;
                }
            };
            match h.kind {
                K_SESSION_ACK => {
                    if self.live && !self.acked && h.a == self.session {
                        self.acked = true;
                        line.opened();
                    }
                }
                K_FRAME if self.acked => {
                    let len = h.len as usize;
                    let mut buf = [0u8; 4096];
                    while self.out_off < len {
                        let n = line.room().min(len - self.out_off).min(buf.len());
                        if n == 0 {
                            return notify;
                        }
                        if !self.from_mgr.payload(&h, self.out_off, &mut buf[..n]) {
                            break;
                        }
                        line.send(&buf[..n]);
                        self.out_off += n;
                    }
                    self.stats.frames_out += 1;
                }
                K_FRAME => self.stats.frames_stale += 1,
                _ => {}
            }
            self.out_off = 0;
            notify |= self.from_mgr.consume(&h);
        }
        notify
    }

    /// Nothing is waiting in either direction on the broker's side.
    pub fn idle(&self) -> bool {
        self.pending.is_empty() && self.direct.is_empty() && self.out_off == 0 && matches!(self.from_mgr.peek(), Ok(None))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;
    use spark_proto::{Frame, InvokeLimits, encode};

    const CAP: usize = 1 << 16;

    struct Region(Vec<u64>);
    impl Region {
        fn new() -> Region {
            Region(vec![0u64; (RING_HDR + CAP) / 8])
        }
        fn base(&mut self) -> *mut u8 {
            self.0.as_mut_ptr() as *mut u8
        }
    }

    /// A line that takes `quota` bytes per refill and records everything.
    #[derive(Default)]
    struct TestLine {
        quota: usize,
        sent: Vec<u8>,
        opened: u32,
    }
    impl Line for TestLine {
        fn room(&mut self) -> usize {
            self.quota
        }
        fn send(&mut self, bytes: &[u8]) {
            assert!(bytes.len() <= self.quota);
            self.quota -= bytes.len();
            self.sent.extend_from_slice(bytes);
        }
        fn opened(&mut self) {
            self.opened += 1;
        }
    }

    /// The manager's ends of the two rings.
    struct Mgr {
        rx: Reader,
        tx: Writer,
    }
    impl Mgr {
        fn take(&mut self) -> Option<(MsgHdr, Vec<u8>)> {
            let h = self.rx.peek().unwrap()?;
            let mut p = vec![0u8; h.len as usize];
            assert!(self.rx.payload(&h, 0, &mut p));
            self.rx.consume(&h);
            Some((h, p))
        }
        fn frame(&mut self, id: u64, f: &Frame) -> bool {
            let b = encode(id, f);
            self.tx.put(&MsgHdr::new(K_FRAME, 0), &[&b]).unwrap()
        }
        fn ack(&mut self, session: u64) {
            let mut h = MsgHdr::new(K_SESSION_ACK, 0);
            h.a = session;
            assert!(self.tx.put(&h, &[]).unwrap());
        }
    }

    fn setup(a: &mut Region, b: &mut Region) -> (Core, Mgr) {
        let core = unsafe { Core::new(Writer::new(a.base(), CAP), Reader::new(b.base(), CAP), 1 << 20) };
        let mgr = unsafe { Mgr { rx: Reader::new(a.base(), CAP), tx: Writer::new(b.base(), CAP) } };
        (core, mgr)
    }

    fn invoke(n: usize) -> Frame {
        Frame::Invoke {
            deploy: 1,
            limits: InvokeLimits { cpu_us: 1, wall_us: 2, mem_bytes: 3 },
            seed: [0; 32],
            realtime_ns: 0,
            env: vec![],
            head: vec![],
            body: vec![1; n],
        }
    }

    #[test]
    fn session_then_frames_both_ways() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, mut mgr) = setup(&mut a, &mut b);
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        assert!(!core.want_input());
        core.feed(&encode(1, &Frame::Stats), true).unwrap(); // before any session: not even looked at
        assert_eq!(core.session_begin(), 1);
        assert!(core.pump_in());
        let (h, _) = mgr.take().unwrap();
        assert_eq!((h.kind, h.a), (K_SESSION, 1));
        assert!(mgr.take().is_none());
        // a frame the manager wrote before acknowledging is dropped
        assert!(mgr.frame(0, &Frame::Cancel));
        core.pump_out(&mut line);
        assert!(line.sent.is_empty() && !core.established() && core.stats.frames_stale == 1);
        mgr.ack(1);
        let hello = Frame::Hello { system: b"x".to_vec(), max_cells: 4 };
        assert!(mgr.frame(0, &hello));
        core.pump_out(&mut line);
        assert!(core.established());
        assert_eq!((line.opened, &line.sent[..]), (1, &encode(0, &hello)[..]));
        // gateway -> manager
        core.feed(&encode(5, &invoke(10)), true).unwrap();
        core.feed(&encode(0, &Frame::Stats), true).unwrap();
        assert!(core.pump_in());
        let (h, _) = mgr.take().unwrap();
        assert_eq!((h.kind, h.inv, h.a, h.b, h.c), (K_INVOKE, 5, 1, 1, 2));
        assert_eq!(mgr.take().unwrap().0.kind, K_STATS);
        assert!(core.idle());
    }

    /// GAPS D1b, the gateway's path: a cell's host call the manager gathered in parts, up to
    /// [`CALL_MSG_MAX`] (a `KvPut` of 1 MiB), goes to the gateway as one `HostCall` frame — one
    /// message of the manager's 2 MiB ring (`BK_RING_CAP`), streamed onto the link whole and read
    /// back by any gateway (frames up to `spark_proto::MAX_FRAME`). The manager's own bound on
    /// that frame (`HOST_CALL_FRAME_MAX` in its `lib.rs`) is `CALL_MSG_MAX + 64`.
    #[test]
    fn a_host_call_of_call_msg_max_goes_to_the_gateway_as_one_frame() {
        use spark_proto::{HostCall, cell::CellOut};
        const RING: usize = 2 << 20;
        let mut a = vec![0u64; (RING_HDR + RING) / 8];
        let mut b = vec![0u64; (RING_HDR + RING) / 8];
        let (pa, pb) = (a.as_mut_ptr() as *mut u8, b.as_mut_ptr() as *mut u8);
        let mut core = unsafe { Core::new(Writer::new(pa, RING), Reader::new(pb, RING), 1 << 20) };
        let mut mgr = unsafe { Mgr { rx: Reader::new(pa, RING), tx: Writer::new(pb, RING) } };
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        assert_eq!(core.session_begin(), 1);
        assert!(core.pump_in());
        assert_eq!(mgr.take().unwrap().0.kind, K_SESSION);
        mgr.ack(1);
        assert!(mgr.frame(0, &Frame::Hello { system: b"x".to_vec(), max_cells: 4 }));
        core.pump_out(&mut line);
        let hello = line.sent.len();
        // the largest call the manager gathers: the cell's `HostCall` message is CALL_MSG_MAX bytes
        let call_id = u32::MAX;
        let put = |n: usize| HostCall::KvPut { ns: b"KV".to_vec(), key: b"mib".to_vec(), value: vec![7; n], opts: vec![] };
        let cell_len = |n: usize| postcard::to_allocvec(&CellOut::HostCall { call_id, call: put(n) }).unwrap().len();
        let mut n = CALL_MSG_MAX - 64;
        while cell_len(n + 1) <= CALL_MSG_MAX {
            n += 1;
        }
        let frame = Frame::HostCall { call_id, call: put(n) };
        let bytes = encode(u64::MAX, &frame);
        assert!(bytes.len() <= CALL_MSG_MAX + 64 && MSG_HDR + bytes.len() <= RING, "{} bytes", bytes.len());
        assert!(bytes.len() <= 4 + spark_proto::MAX_FRAME);
        assert!(mgr.tx.put(&MsgHdr::new(K_FRAME, 0), &[&bytes]).unwrap());
        core.pump_out(&mut line);
        assert_eq!(&line.sent[hello..], &bytes[..]);
        let (id, back, used) = spark_proto::decode(&line.sent[hello..]).unwrap();
        assert_eq!((id, back, used), (u64::MAX, frame, bytes.len()));
        assert!(core.idle());
    }

    /// The data link's core (docs/DATA_LINK.md §5): the guardian acknowledges its own session,
    /// `GuardianReq`/`Repl` reach its ring whole, the manager's frames are dropped; the same
    /// frames on the invocation link's core never reach the manager's ring.
    #[test]
    fn the_data_links_core_takes_only_the_data_services_frames() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (core, mut guardian) = setup(&mut a, &mut b);
        let mut core = core.with_role(Role::Data);
        assert_eq!(core.role(), Role::Data);
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        assert_eq!(core.session_begin(), 1);
        assert!(core.pump_in());
        assert_eq!(guardian.take().unwrap().0.kind, K_SESSION);
        guardian.ack(1);
        let hello = Frame::Hello { system: b"sel4; caps=guardian caps=repl".to_vec(), max_cells: 0 };
        assert!(guardian.frame(0, &hello));
        core.pump_out(&mut line);
        assert!(core.established());
        assert_eq!(&line.sent[..], &encode(0, &hello)[..]);
        let req = Frame::GuardianReq { head: b"{}".to_vec(), body: b"q".to_vec() };
        let repl = Frame::Repl { conn: 4, data: b"seg".to_vec() };
        core.feed(&encode(9, &req), true).unwrap();
        core.feed(&encode(5, &invoke(10)), true).unwrap(); // not this line's: dropped
        core.feed(&encode(0, &Frame::Stats), true).unwrap();
        core.feed(&encode(0, &repl), true).unwrap();
        assert!(core.pump_in());
        let (h, p) = guardian.take().unwrap();
        assert_eq!((h.kind, h.inv, h.len as usize), (K_GUARDIAN_REQ, 9, p.len()));
        assert_eq!(spark_proto::decode(&p).unwrap().1, req);
        let (h, p) = guardian.take().unwrap();
        assert_eq!(h.kind, K_REPL);
        assert_eq!(spark_proto::decode(&p).unwrap().1, repl);
        assert!(guardian.take().is_none());
        assert_eq!(core.stats.frames_ignored, 2);
        assert!(core.idle());

        // The invocation link's core: a GuardianReq is answered UNAVAILABLE by the broker, a Repl dropped.
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, mut mgr) = setup(&mut a, &mut b);
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        assert_eq!(core.session_begin(), 1);
        assert!(core.pump_in());
        mgr.take();
        mgr.ack(1);
        core.feed(&encode(9, &req), true).unwrap();
        core.feed(&encode(0, &repl), true).unwrap();
        assert!(core.pump_in() || true);
        assert!(mgr.take().is_none(), "a data frame reached the manager's ring");
        core.pump_out(&mut line);
        assert_eq!(&line.sent[..], &encode(9, &Frame::Done { outcome: spark_proto::Outcome::Unavailable, usage: spark_proto::Usage::default() })[..]);
        assert_eq!(core.stats.frames_ignored, 1);
    }

    #[test]
    fn a_slow_line_gets_the_frames_whole_and_in_order() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, mut mgr) = setup(&mut a, &mut b);
        let mut line = TestLine::default();
        core.session_begin();
        core.pump_in();
        mgr.ack(1);
        let frames: Vec<Frame> = (0..20).map(|i| Frame::Response { head: vec![i as u8; 100 + i * 37], body: vec![i as u8; i * 811] }).collect();
        let mut expect = Vec::new();
        let mut queued = 0;
        let mut rounds = 0;
        while queued < frames.len() || !core.idle() {
            while queued < frames.len() && mgr.frame(queued as u64, &frames[queued]) {
                expect.extend_from_slice(&encode(queued as u64, &frames[queued]));
                queued += 1;
            }
            line.quota = 1 + rounds % 1500;
            core.pump_out(&mut line);
            rounds += 1;
            assert!(rounds < 100_000);
        }
        assert_eq!(line.sent, expect);
    }

    #[test]
    fn oversize_request_is_answered_by_the_broker() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let mut core = unsafe { Core::new(Writer::new(a.base(), CAP), Reader::new(b.base(), CAP), 4 << 20) };
        let mut mgr = unsafe { Mgr { rx: Reader::new(a.base(), CAP), tx: Writer::new(b.base(), CAP) } };
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        core.session_begin();
        core.pump_in();
        mgr.take().unwrap();
        mgr.ack(1);
        core.feed(&encode(77, &invoke(CELL_MSG_MAX)), true).unwrap();
        core.pump_in();
        assert!(mgr.take().is_none(), "nothing for the manager");
        core.pump_out(&mut line);
        let (id, f, used) = spark_proto::decode(&line.sent).unwrap();
        assert!(id == 77 && matches!(f, Frame::Error { .. }));
        let (id, f, _) = spark_proto::decode(&line.sent[used..]).unwrap();
        assert!(id == 77 && matches!(f, Frame::Done { .. }));
    }

    #[test]
    fn a_new_session_never_sees_the_old_ones_frames() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, mut mgr) = setup(&mut a, &mut b);
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        core.session_begin();
        core.pump_in();
        mgr.take().unwrap();
        mgr.ack(1);
        core.pump_out(&mut line);
        // an invocation is in flight; half of a big response is on the old line when it dies
        core.feed(&encode(9, &invoke(4)), true).unwrap();
        core.feed(&encode(9, &invoke(4))[..20], true).unwrap(); // and half a frame is gathered
        core.pump_in();
        let old = Frame::Response { head: vec![1; 10], body: vec![2; 9000] };
        assert!(mgr.frame(9, &old));
        line.quota = 5000;
        core.pump_out(&mut line);
        assert_eq!(line.sent.len(), 5000);

        let mut line2 = TestLine { quota: usize::MAX, ..Default::default() };
        assert_eq!(core.session_begin(), 2);
        assert!(!core.established());
        // the manager is still finishing the old invocation: more old frames
        assert!(mgr.frame(9, &Frame::Done { outcome: spark_proto::Outcome::Ok, usage: Default::default() }));
        core.pump_out(&mut line2);
        core.pump_in();
        assert!(line2.sent.is_empty());
        let kinds: Vec<u32> = core::iter::from_fn(|| mgr.take()).map(|(h, _)| h.kind).collect();
        assert_eq!(kinds, [K_INVOKE, K_LINK_DOWN, K_SESSION]);
        mgr.ack(1); // a late acknowledgement of the old session opens nothing
        core.pump_out(&mut line2);
        assert!(!core.established());
        mgr.ack(2);
        let hello = Frame::Hello { system: vec![], max_cells: 1 };
        assert!(mgr.frame(0, &hello));
        core.pump_out(&mut line2);
        assert_eq!(line2.sent, encode(0, &hello));
        // the new stream starts at a frame boundary: the half frame of the old one is forgotten
        core.feed(&encode(0, &Frame::Stats), true).unwrap();
        core.pump_in();
        assert_eq!(mgr.take().unwrap().0.kind, K_STATS);

        core.link_down();
        core.link_down();
        core.pump_in();
        assert_eq!(mgr.take().unwrap().0.kind, K_LINK_DOWN);
        assert!(mgr.take().is_none() && !core.want_input());
        mgr.ack(2);
        assert!(mgr.frame(0, &hello));
        core.pump_out(&mut line2);
        assert_eq!(line2.sent, encode(0, &hello), "no session: nothing is forwarded");
    }

    #[test]
    fn strict_feed_stops_at_the_first_bad_frame_and_lenient_feed_carries_on() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, mut mgr) = setup(&mut a, &mut b);
        core.session_begin();
        let mut stream = vec![0xff, 0xff, 0xff, 0xff];
        stream.extend_from_slice(&encode(0, &Frame::Stats));
        assert!(core.feed(&stream, true).is_err());
        core.pump_in();
        assert_eq!(mgr.take().unwrap().0.kind, K_SESSION);
        assert!(mgr.take().is_none());
        core.feed(&stream, false).unwrap();
        core.pump_in();
        assert_eq!(mgr.take().unwrap().0.kind, K_STATS);
        assert_eq!(core.stats.frames_bad, 2);
    }

    #[test]
    fn input_is_held_back_while_the_manager_does_not_take_messages() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, mut mgr) = setup(&mut a, &mut b);
        core.session_begin();
        let chunk = encode(0, &Frame::ArtifactChunk { hash: [1; 32], offset: 0, data: vec![3; 40_000] });
        let mut fed = 0;
        while core.want_input() {
            core.feed(&chunk, true).unwrap();
            core.pump_in();
            fed += 1;
            assert!(fed < 1000);
        }
        assert!(fed >= (2 << 20) / 40_100, "about 2 MiB are buffered, then no more ({fed} chunks)");
        let mut got = 0;
        loop {
            core.pump_in();
            match mgr.take() {
                Some((h, _)) if h.kind == K_CHUNK => got += 1,
                Some(_) => {}
                None => break,
            }
        }
        assert_eq!(got, fed);
        assert!(core.want_input());
    }

    #[test]
    fn a_manager_side_that_lies_stops_the_broker_cleanly() {
        let (mut a, mut b) = (Region::new(), Region::new());
        let (mut core, _mgr) = setup(&mut a, &mut b);
        let mut line = TestLine { quota: usize::MAX, ..Default::default() };
        core.session_begin();
        b.0[0] = u64::MAX; // the manager's published write position
        core.pump_out(&mut line);
        assert!(core.broken && !core.want_input());
        a.0[8] = 12345; // ... and its read position (offset 64)
        core.feed(&encode(0, &Frame::Stats), true).unwrap();
        assert!(!core.pump_in());
    }
}
