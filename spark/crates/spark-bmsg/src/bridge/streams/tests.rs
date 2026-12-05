// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's side of a session with streams against the real multiplexer: a gateway's `Mux`, the
//! broker's `Mux` and `Core`, the two rings, and a manager played by the test — one message at a
//! time, as the real one.

extern crate std;
use super::*;
use alloc::collections::BTreeSet;
use alloc::vec;
use spark_link::mux::{Config, Role as End};
use spark_proto::{ArtifactKind, HostCall, InvokeLimits, Outcome, Usage, decode, encode};

/// Data bytes of each ring (2 MiB in an image).
const CAP: usize = 1 << 20;
const CHUNK: usize = 256 << 10;

struct Region(Vec<u64>);
impl Region {
    fn new() -> Region {
        Region(vec![0u64; (RING_HDR + CAP) / 8])
    }
    fn base(&mut self) -> *mut u8 {
        self.0.as_mut_ptr() as *mut u8
    }
}

/// The gateway, the wire, the broker and the manager's ends of the rings.
struct World {
    core: Core,
    node: Mux,
    gw: Mux,
    rx: Reader,
    tx: Writer,
    _rings: (Region, Region),
    /// What the gateway has read from each stream and not looked at yet.
    got: BTreeMap<u32, Vec<u8>>,
    /// Streams whose end the gateway has read.
    ended: BTreeSet<u32>,
    /// Streams the node reset, with the code.
    resets: BTreeMap<u32, u8>,
    /// Streams the node opened: (stream, service).
    opened: Vec<(u32, u8)>,
    /// Streams the gateway does not read for now.
    deaf: BTreeSet<u32>,
}

impl World {
    /// A session with streams that the manager has acknowledged and greeted.
    fn new() -> World {
        let (mut a, mut b) = (Region::new(), Region::new());
        let core = unsafe { Core::new(Writer::new(a.base(), CAP), Reader::new(b.base(), CAP), 4 + spark_proto::MAX_FRAME) };
        let (rx, tx) = unsafe { (Reader::new(a.base(), CAP), Writer::new(b.base(), CAP)) };
        let mut w = World {
            core,
            node: Mux::new(End::Responder, Config::default()),
            gw: Mux::new(End::Initiator, Config::default()),
            rx,
            tx,
            _rings: (a, b),
            got: BTreeMap::new(),
            ended: BTreeSet::new(),
            resets: BTreeMap::new(),
            opened: Vec::new(),
            deaf: BTreeSet::new(),
        };
        let s = w.core.session_begin_streams();
        assert!(w.core.has_streams());
        w.run();
        let (h, _) = w.take().unwrap();
        assert_eq!((h.kind, h.a), (K_SESSION, s));
        w.ack(s);
        w.frame(0, &Frame::Hello { system: b"node; caps=offer".to_vec(), max_cells: 4 });
        w.run();
        w
    }

    // ---- the manager
    fn take(&mut self) -> Option<(MsgHdr, Vec<u8>)> {
        let h = self.rx.peek().unwrap()?;
        let mut p = vec![0u8; h.len as usize];
        assert!(self.rx.payload(&h, 0, &mut p));
        self.rx.consume(&h);
        Some((h, p))
    }
    /// The kinds of everything waiting for the manager.
    fn kinds(&mut self) -> Vec<u32> {
        core::iter::from_fn(|| self.take()).map(|(h, _)| h.kind).collect()
    }
    fn frame(&mut self, id: u64, f: &Frame) {
        assert!(self.tx.put(&MsgHdr::new(K_FRAME, 0), &[&encode(id, f)]).unwrap(), "the ring to the broker is full");
    }
    fn ack(&mut self, session: u64) {
        let mut h = MsgHdr::new(K_SESSION_ACK, 0);
        h.a = session;
        assert!(self.tx.put(&h, &[]).unwrap());
    }

    // ---- the wire and the gateway's reading
    /// Carry frames both ways, with the broker's turn after each, until nothing moves. The
    /// gateway reads all that comes; the manager does nothing by itself.
    fn run(&mut self) {
        let mut f = Vec::new();
        loop {
            let mut moved = false;
            loop {
                f.clear();
                if !self.gw.next_frame(&mut f, 16_000) {
                    break;
                }
                self.node.on_frame(&f).unwrap();
                self.core.streams_turn(&mut self.node);
                moved = true;
            }
            self.core.streams_turn(&mut self.node);
            loop {
                f.clear();
                if !self.node.next_frame(&mut f, 16_000) {
                    break;
                }
                self.gw.on_frame(&f).unwrap();
                moved = true;
            }
            while let Some(ev) = self.gw.event() {
                match ev {
                    Event::Opened { id, service, .. } => {
                        self.opened.push((id, service));
                        self.got.entry(id).or_default();
                    }
                    Event::Reset { id, code } | Event::Left { id, code } => {
                        self.resets.insert(id, code);
                    }
                    _ => {}
                }
            }
            let ids: Vec<u32> = self.got.keys().copied().filter(|id| !self.ended.contains(id) && !self.deaf.contains(id)).collect();
            for id in ids {
                let mut buf = [0u8; 8192];
                loop {
                    match self.gw.read(id, &mut buf) {
                        Ok(Read::Bytes(n)) => {
                            self.got.get_mut(&id).unwrap().extend_from_slice(&buf[..n]);
                            moved = true;
                        }
                        Ok(Read::End) => {
                            self.ended.insert(id);
                            moved = true;
                            break;
                        }
                        Ok(Read::Pending) | Err(_) => break,
                    }
                }
            }
            if !moved {
                break;
            }
        }
    }

    /// A stream of the gateway's.
    fn open(&mut self, service: u8) -> u32 {
        let id = self.gw.open(service, service == service::BULK).unwrap();
        self.got.insert(id, Vec::new());
        id
    }
    /// One frame of exchange `id` on stream `sid` (it must fit the stream's buffer).
    fn send(&mut self, sid: u32, id: u64, f: &Frame) {
        let b = encode(id, f);
        assert_eq!(self.gw.send(sid, &b), Ok(b.len()));
    }
    /// Bytes on several streams at once, each from where it stopped (`off`), until nothing more
    /// goes. A stream the node has ended takes no more: the rest of its bytes counts as gone.
    fn pour(&mut self, what: &[(u32, Vec<u8>)], off: &mut [usize]) {
        loop {
            let mut moved = false;
            for (i, (sid, b)) in what.iter().enumerate() {
                if off[i] < b.len() {
                    let n = self.gw.send(*sid, &b[off[i]..]).unwrap_or(b.len() - off[i]);
                    off[i] += n;
                    moved |= n > 0;
                }
            }
            self.run();
            if !moved {
                break;
            }
        }
    }
    /// A whole exchange of one frame: stream, frame, the gateway's end.
    fn call(&mut self, id: u64, f: &Frame) -> u32 {
        let sid = self.open(service::CALL);
        self.send(sid, id, f);
        self.gw.finish(sid).unwrap();
        sid
    }
    /// The whole frames the gateway has read from stream `sid` since it last looked.
    fn frames(&mut self, sid: u32) -> Vec<(u64, Frame)> {
        let buf = self.got.get_mut(&sid).unwrap();
        let mut out = Vec::new();
        while let Ok((id, f, used)) = decode(buf) {
            out.push((id, f));
            buf.drain(..used);
        }
        out
    }
}

fn stats_reply(n: u64) -> Frame {
    Frame::StatsReply { items: vec![(b"n".to_vec(), n)] }
}

fn invoke(n: usize) -> Frame {
    Frame::Invoke { deploy: 1, limits: InvokeLimits { cpu_us: 1, wall_us: 2, mem_bytes: 3 }, seed: [0; 32], realtime_ns: 0, env: vec![], head: vec![], body: vec![1; n] }
}

fn done() -> Frame {
    Frame::Done { outcome: Outcome::Ok, usage: Usage::default() }
}

#[test]
fn the_greeting_comes_on_the_nodes_own_stream_and_an_answer_on_the_stream_of_its_request() {
    let mut w = World::new();
    // The manager's `Hello` has id 0: the node opens a stream for it.
    assert_eq!(w.opened, [(2, service::REPORT)]);
    assert!(matches!(&w.frames(2)[..], [(0, Frame::Hello { max_cells: 4, .. })]));

    let sid = w.call(7, &Frame::Stats);
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv), (K_STATS, 7), "the message carries the exchange's number");
    assert!(w.take().is_none());
    w.frame(7, &stats_reply(1));
    w.run();
    assert_eq!(w.frames(sid), [(7, stats_reply(1))]);
    // The gateway had finished its side: with the answer the node finishes its own, and the
    // stream is gone at both ends without a reset.
    assert!(w.ended.contains(&sid) && w.resets.is_empty());
    assert_eq!(w.core.streams_state(), (0, 0, false));
    assert_eq!((w.node.streams(), w.gw.streams()), (1, 1), "only the node's own stream is left");
    assert_eq!((w.core.stats.streams_opened, w.core.stats.frames_out, w.core.stats.frames_unrouted), (1, 2, 0));

    // The node's later words come on the same stream.
    w.frame(0, &Frame::Hello { system: b"again".to_vec(), max_cells: 1 });
    w.run();
    assert!(matches!(&w.frames(2)[..], [(0, Frame::Hello { max_cells: 1, .. })]));
    assert_eq!(w.opened.len(), 1);
}

#[test]
fn exchanges_in_flight_together_each_get_their_own_answer() {
    let mut w = World::new();
    let a = w.call(11, &Frame::Stats);
    let b = w.call(12, &Frame::EdgeUsage);
    let c = w.call(13, &Frame::EdgeCsr);
    w.run();
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.inv)).collect();
    assert_eq!(seen, [(K_STATS, 11), (K_EDGE_USAGE, 12), (K_EDGE_CSR_GET, 13)], "in the order they came on the wire");
    // Whatever order the answers are written in, each finds its stream.
    w.frame(13, &Frame::EdgeCsrReply { csr: vec![3; 300] });
    w.frame(11, &stats_reply(11));
    w.frame(12, &Frame::EdgeUsageReply { items: vec![], logs: vec![], logs_dropped: 12 });
    w.run();
    assert_eq!(w.frames(a), [(11, stats_reply(11))]);
    assert_eq!(w.frames(b), [(12, Frame::EdgeUsageReply { items: vec![], logs: vec![], logs_dropped: 12 })]);
    assert_eq!(w.frames(c), [(13, Frame::EdgeCsrReply { csr: vec![3; 300] })]);
    assert!([a, b, c].iter().all(|s| w.ended.contains(s)));
    assert_eq!(w.core.streams_state(), (0, 0, false));

    // An answer the broker gives itself (a chain that is no chain) goes to its stream too.
    let d = w.call(14, &Frame::EdgeCert { chain: vec![] });
    w.run();
    assert!(w.take().is_none());
    assert!(matches!(&w.frames(d)[..], [(14, Frame::EdgeCertTaken { error: Some(_) })]));
    assert!(w.ended.contains(&d));
}

#[test]
fn an_upload_does_not_hold_a_short_exchange() {
    let mut w = World::new();
    let hash = [9u8; 32];
    const CHUNKS: usize = 24; // 6 MiB
    let up = w.open(service::BULK);
    // "Do you have it?" on the upload's own stream; the node wants it.
    w.send(up, 21, &Frame::ArtifactOffer { hash, len: (CHUNKS * CHUNK) as u64, kind: ArtifactKind::Module, sig: vec![5; 10] });
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv, h.c), (K_ARTIFACT, 21, 1));
    w.frame(21, &Frame::ArtifactWanted { hash });
    w.run();
    assert_eq!(w.frames(up), [(21, Frame::ArtifactWanted { hash })]);
    assert!(!w.ended.contains(&up), "the gateway has not finished: the stream stays");

    let mut bytes = encode(21, &Frame::Artifact { hash, len: (CHUNKS * CHUNK) as u64, kind: ArtifactKind::Module, sig: vec![5; 10] });
    for i in 0..CHUNKS {
        bytes.extend_from_slice(&encode(21, &Frame::ArtifactChunk { hash, offset: (i * CHUNK) as u64, data: vec![i as u8; CHUNK] }));
    }
    let (mut off, mut finished) = (0, false);
    let (mut chunks, mut asked_at, mut answered_at, mut call) = (0, None, None, None);
    let mut rounds = 0;
    while chunks < CHUNKS {
        rounds += 1;
        assert!(rounds < 10_000, "the upload stalled at chunk {chunks}");
        if off < bytes.len() {
            off += w.gw.send(up, &bytes[off..]).unwrap();
        }
        if off == bytes.len() && !finished {
            w.gw.finish(up).unwrap();
            finished = true;
        }
        // In the middle of it the gateway pulls the usage.
        if chunks >= 8 && call.is_none() {
            call = Some(w.call(22, &Frame::EdgeUsage));
            asked_at = Some(chunks);
        }
        w.run();
        // The manager takes one message a round.
        match w.take() {
            Some((h, p)) if h.kind == K_CHUNK => {
                assert_eq!((h.inv, h.a as usize, p[32]), (21, chunks * CHUNK, chunks as u8), "chunks in order, whole");
                chunks += 1;
            }
            Some((h, _)) if h.kind == K_EDGE_USAGE => {
                assert_eq!(h.inv, 22);
                answered_at = Some(chunks);
                w.frame(22, &Frame::EdgeUsageReply { items: vec![], logs: vec![], logs_dropped: 0 });
            }
            Some((h, _)) => assert_eq!(h.kind, K_ARTIFACT),
            None => {}
        }
    }
    let (asked_at, answered_at, call) = (asked_at.unwrap(), answered_at.unwrap(), call.unwrap());
    // Chunks never fill more than half the manager's ring (two of them in this one): that is
    // all a short exchange can find before it.
    assert!(answered_at - asked_at <= 3 && answered_at < CHUNKS - 8, "asked at chunk {asked_at}, reached the manager at chunk {answered_at}");
    assert_eq!(w.frames(call).len(), 1);
    assert!(w.ended.contains(&call));
    // The upload's answer ends its stream.
    assert!(w.frames(up).is_empty());
    w.frame(21, &Frame::ArtifactStored { hash, error: None });
    w.run();
    assert_eq!(w.frames(up), [(21, Frame::ArtifactStored { hash, error: None })]);
    assert!(w.ended.contains(&up) && w.resets.is_empty());
    assert_eq!(w.core.streams_state(), (0, 0, false));
    assert!(w.core.stats.gathered_peak as usize <= 2 * (CHUNK + 4096), "one chunk gathered and one waiting at most: {}", w.core.stats.gathered_peak);
}

#[test]
fn while_an_invocation_runs_only_its_own_frames_reach_the_manager() {
    let mut w = World::new();
    let inv = w.open(service::INVOKE);
    w.send(inv, 31, &invoke(100));
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv, h.a), (K_INVOKE, 31, 1));
    // The cell makes a host call; meanwhile other exchanges arrive.
    w.frame(31, &Frame::HostCall { call_id: 0, call: HostCall::Sleep { us: 5 } });
    let stats = w.call(32, &Frame::Stats);
    let cfg = w.open(service::CONFIG);
    w.send(cfg, 33, &Frame::Evict { deploy: 1 });
    let second = w.open(service::INVOKE);
    w.send(second, 34, &invoke(10));
    w.run();
    assert!(w.take().is_none(), "the manager would drop anything that is not this invocation's");
    assert_eq!(w.core.streams_state(), (4, 3, true));
    assert_eq!(w.frames(inv), [(31, Frame::HostCall { call_id: 0, call: HostCall::Sleep { us: 5 } })]);
    // The result of the host call is the invocation's: it goes through.
    w.send(inv, 31, &Frame::HostCallResult { call_id: 0, result: Ok(spark_proto::HostReply::Unit) });
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv, h.a), (K_RESULT, 31, 0));
    assert!(w.take().is_none());
    w.frame(31, &Frame::Response { head: vec![1; 10], body: vec![2; 300_000] });
    w.frame(31, &done());
    w.run();
    // `Done` ends the invocation's stream and lets the others through, in the order they came —
    // up to the next invocation, which holds the rest back again.
    let got = w.frames(inv);
    assert!(got.len() == 2 && got[1] == (31, done()));
    // The gateway never finishes an invocation's stream itself (host-call results may follow
    // until the end), so the node ends it both ways: its end, then "nothing more is read here".
    assert!(w.ended.contains(&inv));
    assert_eq!(w.resets.remove(&inv), Some(mux::RESET_CANCEL));
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.inv)).collect();
    assert_eq!(seen, [(K_STATS, 32), (K_EVICT, 33), (K_INVOKE, 34)]);
    w.frame(32, &stats_reply(32));
    w.frame(34, &done());
    w.run();
    assert_eq!(w.frames(stats), [(32, stats_reply(32))]);
    assert_eq!(w.frames(second), [(34, done())]);
    assert_eq!(w.resets.remove(&second), Some(mux::RESET_CANCEL));
    assert_eq!(w.core.streams_state(), (1, 0, false), "the stream of settings stays for the session");
    // The gateway ends the stream of settings: the node ends its side at once (nothing is answered there).
    w.gw.finish(cfg).unwrap();
    w.run();
    assert!(w.ended.contains(&cfg));
    assert_eq!(w.core.streams_state(), (0, 0, false));
    assert!(w.resets.is_empty(), "{:?}", w.resets);
}

#[test]
fn an_invocation_the_gateway_gives_up_is_cancelled_and_still_holds_the_others_until_it_is_done() {
    let mut w = World::new();
    let inv = w.open(service::INVOKE);
    w.send(inv, 41, &invoke(100));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    // The gateway's caller gave up (its wall limit): the stream is reset.
    w.gw.reset(inv, mux::RESET_CANCEL);
    let stats = w.call(42, &Frame::Stats);
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv), (K_CANCEL, 41));
    assert!(w.take().is_none(), "the manager is still in the invocation");
    assert_eq!(w.core.streams_state(), (1, 1, true));
    // The cell's last words have nowhere to go; `Done` frees the manager.
    w.frame(41, &Frame::Error { text: b"cancelled".to_vec() });
    w.frame(41, &done());
    w.run();
    assert_eq!(w.core.stats.frames_unrouted, 2);
    assert_eq!(w.kinds(), [K_STATS]);
    w.frame(42, &stats_reply(42));
    w.run();
    assert_eq!(w.frames(stats), [(42, stats_reply(42))]);

    // A request too large for a cell is answered by the broker on the invocation's stream; the
    // manager never sees it, and nothing is held back for it.
    let big = w.open(service::INVOKE);
    let b = encode(43, &invoke(CELL_MSG_MAX));
    let mut off = 0;
    while off < b.len() {
        off += w.gw.send(big, &b[off..]).unwrap();
        w.run();
    }
    assert!(w.take().is_none());
    let got = w.frames(big);
    assert!(matches!(&got[..], [(43, Frame::Error { .. }), (43, Frame::Done { outcome: Outcome::Trap, .. })]), "{got:?}");
    assert!(w.ended.contains(&big));
    assert_eq!(w.core.streams_state(), (0, 0, false));
}

#[test]
fn what_is_not_an_exchange_ends_its_stream_and_the_session_goes_on() {
    let mut w = World::new();
    let reset_of = |w: &mut World, sid: u32| {
        w.run();
        w.resets.remove(&sid)
    };
    // A service the node does not serve.
    let s = w.open(service::REPORT);
    w.send(s, 50, &Frame::Stats);
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_REFUSED));
    let s = w.open(77);
    assert_eq!(w.gw.send(s, b"x"), Ok(1));
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_REFUSED));
    // The node's own number.
    let s = w.call(0, &Frame::Stats);
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    // A number that another stream holds.
    let held = w.open(service::CALL);
    w.send(held, 51, &Frame::Stats);
    let s = w.call(51, &Frame::Stats);
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    // Another number than the stream's first.
    let s = w.open(service::CONFIG);
    w.send(s, 52, &Frame::Evict { deploy: 1 });
    w.send(s, 53, &Frame::Evict { deploy: 2 });
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    // An invocation's frames on a stream that is not an invocation's, and the reverse.
    let s = w.call(54, &invoke(10));
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    let s = w.call(55, &Frame::HostCallResult { call_id: 0, result: Ok(spark_proto::HostReply::Unit) });
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    let s = w.open(service::INVOKE);
    w.send(s, 56, &Frame::Stats);
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    // Bytes that are no frame; a frame longer than the stream's service carries; half a frame.
    let s = w.open(service::CALL);
    let mut junk = encode(57, &Frame::Stats);
    let n = junk.len();
    junk[n - 1] = 0xff;
    junk.extend_from_slice(&[0xff; 8]);
    w.gw.send(s, &junk).unwrap();
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    let s = w.open(service::CALL);
    w.gw.send(s, &((2u32 << 20).to_le_bytes())).unwrap();
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));
    let s = w.open(service::CALL);
    let b = encode(58, &Frame::Stats);
    w.gw.send(s, &b[..b.len() - 2]).unwrap();
    w.gw.finish(s).unwrap();
    assert_eq!(reset_of(&mut w, s), Some(mux::RESET_ERROR));

    // Of all that the manager saw two messages: the stream that held number 51, and the first
    // frame of the stream of settings that then changed its number.
    assert_eq!(w.kinds(), [K_STATS, K_EVICT]);
    assert_eq!((w.core.stats.streams_refused, w.core.stats.streams_failed), (2, 9));
    // The session is as good as before.
    w.frame(51, &stats_reply(51));
    w.run();
    assert_eq!(w.frames(held), [(51, stats_reply(51))]);
    let ok = w.call(59, &Frame::Stats);
    w.run();
    assert_eq!(w.kinds(), [K_STATS]);
    w.frame(59, &stats_reply(59));
    w.run();
    assert_eq!(w.frames(ok), [(59, stats_reply(59))]);
}

#[test]
fn settings_keep_their_order_and_an_answer_nobody_waits_for_is_dropped() {
    let mut w = World::new();
    let cfg = w.open(service::CONFIG);
    w.send(cfg, 60, &Frame::EdgeGrant { tenant: 1, rps: 2, calls: 3, now_ns: 4 });
    w.run();
    w.send(cfg, 60, &Frame::EdgePlan { tenant: 1, free: true });
    let deploy = w.call(61, &Frame::Stats);
    w.run();
    w.send(cfg, 60, &Frame::Undeploy { deploy: 9 });
    w.run();
    let seen: Vec<(u32, u64, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.inv, h.a)).collect();
    // Frames reach the manager in the order they were completed on the wire. The opening frame
    // of a new stream goes out before bytes queued on a stream that is open already: a gateway
    // that needs a setting to be there before its next exchange waits until the setting has
    // gone out (`flush`) before it opens that exchange's stream.
    assert_eq!(seen, [(K_EDGE_GRANT, 60, 1), (K_STATS, 61, 0), (K_EDGE_PLAN, 60, 1), (K_UNDEPLOY, 60, 9)]);

    // The gateway's caller stops waiting after its request has gone out whole: the node still
    // hands the request on, and the answer goes nowhere.
    w.gw.release(deploy);
    let gone = w.call(62, &Frame::EdgeUsage);
    w.gw.release(gone);
    w.run();
    assert_eq!(w.kinds(), [K_EDGE_USAGE], "a request nobody waits to see answered still arrives");
    assert_eq!(w.core.streams_state(), (1, 0, false), "only the stream of settings is left");
    w.frame(61, &stats_reply(61));
    w.frame(62, &Frame::EdgeUsageReply { items: vec![], logs: vec![], logs_dropped: 0 });
    w.run();
    assert_eq!(w.core.stats.frames_unrouted, 2);
    assert_eq!((w.node.streams(), w.gw.streams()), (2, 2), "the node's own stream and the settings'");
}

#[test]
fn settings_said_before_an_exchange_are_in_force_before_it() {
    let mut w = World::new();
    let cfg = w.open(service::CONFIG);
    let a = w.open(service::INVOKE);
    w.send(a, 200, &invoke(10));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    // While an invocation runs: three settings, a request, three more settings, a short
    // exchange — in that order on the wire (the gateway waits for its settings to have gone
    // before it opens the next stream).
    let grant = |t: u64| Frame::EdgeGrant { tenant: t, rps: 1, calls: 1, now_ns: 1 };
    for t in 1..=3 {
        w.send(cfg, 201, &grant(t));
    }
    w.run();
    let b = w.open(service::INVOKE);
    w.send(b, 202, &invoke(10));
    w.run();
    for t in 4..=6 {
        w.send(cfg, 201, &grant(t));
    }
    w.run();
    let stats = w.call(203, &Frame::Stats);
    w.run();
    assert!(w.take().is_none());
    assert_eq!(w.core.streams_state(), (4, 8, true), "every one of them has its place");
    // The invocation ends: everything said before the request is with the manager before it.
    w.frame(200, &done());
    w.run();
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.a)).collect();
    assert_eq!(seen, [(K_EDGE_GRANT, 1), (K_EDGE_GRANT, 2), (K_EDGE_GRANT, 3), (K_INVOKE, 1)]);
    w.frame(202, &done());
    w.run();
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.a)).collect();
    assert_eq!(seen, [(K_EDGE_GRANT, 4), (K_EDGE_GRANT, 5), (K_EDGE_GRANT, 6), (K_STATS, 0)]);
    w.frame(203, &stats_reply(1));
    // The gateway ends the stream of settings with two more on it, behind a third invocation:
    // they are still handed on, and only then is the stream over.
    let c = w.open(service::INVOKE);
    w.send(c, 204, &invoke(10));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    w.send(cfg, 201, &grant(7));
    w.send(cfg, 201, &grant(8));
    w.gw.finish(cfg).unwrap();
    w.gw.release(cfg);
    w.run();
    assert_eq!(w.core.streams_state(), (2, 2, true));
    w.frame(204, &done());
    w.run();
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.a)).collect();
    assert_eq!(seen, [(K_EDGE_GRANT, 7), (K_EDGE_GRANT, 8)]);
    assert_eq!(w.frames(stats), [(203, stats_reply(1))]);
    assert_eq!(w.core.streams_state(), (0, 0, false));
    assert_eq!(w.core.stats.streams_failed, 0);
}

#[test]
fn more_settings_than_are_kept_wait_in_their_window_and_keep_their_place() {
    let mut w = World::new();
    let cfg = w.open(service::CONFIG);
    let a = w.open(service::INVOKE);
    w.send(a, 210, &invoke(10));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    // Twelve apps' secrets of 250 kB each while an invocation runs: 3 MB, more than is kept.
    let secrets: Vec<u8> = (1..=12u64).flat_map(|d| encode(211, &Frame::EdgeSecrets { deploy: d, sealed: vec![d as u8; 250_000] })).collect();
    let what = [(cfg, secrets)];
    let mut off = vec![0];
    w.pour(&what, &mut off);
    let (_, waiting, _) = w.core.streams_state();
    assert_eq!(waiting, 8, "eight of them are kept, the ninth stands in the stream's window");
    assert!(off[0] > 9 * 250_000 && off[0] < 11 * 250_000, "{}", off[0]);
    let peak = w.core.stats.settings_peak as usize;
    assert!(peak > 2_000_000 && peak <= SETTINGS_MAX, "{peak}");
    // Then a request, behind what of the settings is on the wire.
    let b = w.open(service::INVOKE);
    w.send(b, 212, &invoke(10));
    w.run();
    assert!(w.take().is_none());
    // The invocation ends. The ninth app's secrets were on the wire before the request: they
    // are with the manager before it, though they were gathered after it.
    w.frame(210, &done());
    let mut seen = Vec::new();
    loop {
        w.run();
        let n = seen.len();
        seen.extend(core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.a)));
        if seen.len() == n {
            break;
        }
    }
    let mut want: Vec<(u32, u64)> = (1..=9).map(|d| (K_EDGE_SECRETS, d)).collect();
    want.push((K_INVOKE, 1));
    assert_eq!(seen, want);
    // The rest goes on the wire while that request runs, and follows it.
    w.pour(&what, &mut off);
    assert_eq!(off[0], what[0].1.len());
    assert!(w.take().is_none());
    w.frame(212, &done());
    w.run();
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.a)).collect();
    assert_eq!(seen, [(K_EDGE_SECRETS, 10), (K_EDGE_SECRETS, 11), (K_EDGE_SECRETS, 12)]);
    assert_eq!(w.core.streams_state(), (1, 0, false));
    assert!(w.core.stats.settings_peak as usize <= SETTINGS_MAX);
    assert_eq!(w.core.stats.streams_failed, 0);
}

#[test]
fn uploads_go_to_the_manager_one_after_the_other() {
    let mut w = World::new();
    let hash = |n: u8| [n; 32];
    let artifact = |n: u8| Frame::Artifact { hash: hash(n), len: (2 * CHUNK) as u64, kind: ArtifactKind::Bundle, sig: vec![] };
    let chunk = |n: u8, i: usize| Frame::ArtifactChunk { hash: hash(n), offset: (i * CHUNK) as u64, data: vec![n; CHUNK] };
    let (a, b) = (w.open(service::BULK), w.open(service::BULK));
    let whole = |id: u64, n: u8| {
        let mut bytes = encode(id, &artifact(n));
        bytes.extend_from_slice(&encode(id, &chunk(n, 0)));
        bytes.extend_from_slice(&encode(id, &chunk(n, 1)));
        bytes
    };
    let (bytes_a, bytes_b) = (whole(71, 1), whole(72, 2));
    let (mut off_a, mut off_b) = (0, 0);
    let mut seen = Vec::new();
    // Both uploads send at once, the second one first; the manager takes what comes.
    for _ in 0..200 {
        off_b += w.gw.send(b, &bytes_b[off_b..]).unwrap();
        if off_a < bytes_a.len() {
            off_a += w.gw.send(a, &bytes_a[off_a..]).unwrap();
            if off_a == bytes_a.len() {
                w.gw.finish(a).unwrap();
            }
        }
        w.run();
        seen.extend(core::iter::from_fn(|| w.take()).map(|(h, p)| (h.kind, h.inv, p[0])));
    }
    assert_eq!(off_a, bytes_a.len());
    assert!(off_b < bytes_b.len(), "the second upload stands in its window: {off_b} bytes went");
    assert_eq!(seen, [(K_ARTIFACT, 71, 1), (K_CHUNK, 71, 1), (K_CHUNK, 71, 1)], "the second upload waits for the end of the first");
    w.frame(71, &Frame::ArtifactStored { hash: hash(1), error: None });
    for _ in 0..200 {
        if off_b < bytes_b.len() {
            off_b += w.gw.send(b, &bytes_b[off_b..]).unwrap();
            if off_b == bytes_b.len() {
                w.gw.finish(b).unwrap();
            }
        }
        w.run();
        seen.extend(core::iter::from_fn(|| w.take()).map(|(h, p)| (h.kind, h.inv, p[0])));
    }
    assert_eq!(seen[3..], [(K_ARTIFACT, 72, 2), (K_CHUNK, 72, 2), (K_CHUNK, 72, 2)]);
    w.frame(72, &Frame::ArtifactStored { hash: hash(2), error: Some(b"no room".to_vec()) });
    w.run();
    assert_eq!(w.frames(a), [(71, Frame::ArtifactStored { hash: hash(1), error: None })]);
    assert_eq!(w.frames(b), [(72, Frame::ArtifactStored { hash: hash(2), error: Some(b"no room".to_vec()) })]);
    assert!(w.ended.contains(&a) && w.ended.contains(&b) && w.resets.is_empty());
    assert_eq!(w.core.streams_state(), (0, 0, false));
}

#[test]
fn a_request_no_cell_could_take_is_refused_without_being_kept() {
    let mut w = World::new();
    // Four requests of 9 MiB each at once: their size is their first four bytes.
    let big: Vec<(u32, Vec<u8>)> = (0..4u64).map(|i| (w.open(service::INVOKE), encode(80 + i, &invoke(9 << 20)))).collect();
    let mut off = vec![0; 4];
    w.pour(&big, &mut off);
    assert!(off.iter().zip(&big).all(|(o, (_, b))| *o == b.len()), "{off:?}");
    for (i, (sid, _)) in big.iter().enumerate() {
        let got = w.frames(*sid);
        assert!(matches!(&got[..], [(id, Frame::Error { .. }), (_, Frame::Done { outcome: Outcome::Trap, .. })] if *id == 80 + i as u64), "{got:?}");
    }
    assert!(w.take().is_none());
    assert_eq!(w.core.stats.gathered_peak, 0, "read past, not kept");
    assert_eq!(w.core.streams_state(), (0, 0, false));
    // Not a request at all (a frame of settings on an invocation's stream, of that size): its
    // stream ends, as it would have had the frame been gathered.
    let odd = w.open(service::INVOKE);
    let mut off = vec![0];
    w.pour(&[(odd, encode(90, &Frame::EdgeSecrets { deploy: 1, sealed: vec![0; 2 << 20] }))], &mut off);
    assert_eq!(w.resets.remove(&odd), Some(mux::RESET_ERROR));
    assert!(w.take().is_none() && w.frames(odd).is_empty());
}

/// The largest request a cell takes (its `CellIn` is just under the mailbox).
fn full_invoke() -> Frame {
    invoke(CELL_MSG_MAX - 100)
}

#[test]
fn an_invocation_waiting_for_a_host_call_is_not_held_by_the_requests_that_wait_for_it() {
    let mut w = World::new();
    let a = w.open(service::INVOKE);
    w.send(a, 100, &invoke(100));
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv), (K_INVOKE, 100));
    w.frame(100, &Frame::HostCall { call_id: 0, call: HostCall::Sleep { us: 5 } });
    w.run();
    // While it waits for the gateway's answer, the same account sends two requests of 10 MiB:
    // refused at once, behind nobody.
    let big: Vec<(u32, Vec<u8>)> = [(101u64, 10 << 20), (102, (10 << 20) - (100 << 10))].iter().map(|(id, n)| (w.open(service::INVOKE), encode(*id, &invoke(*n)))).collect();
    let mut off = vec![0; 2];
    w.pour(&big, &mut off);
    for (i, (sid, b)) in big.iter().enumerate() {
        assert_eq!(off[i], b.len());
        let got = w.frames(*sid);
        assert!(matches!(&got[..], [(_, Frame::Error { .. }), (_, Frame::Done { outcome: Outcome::Trap, .. })]), "{got:?}");
    }
    assert!(w.core.stats.gathered_peak < 1000, "nothing of them was kept");
    // And thirteen of the largest size a cell takes: twelve fill the bound, the last one stands
    // in its window. None of them can go on before the invocation is done.
    let queued: Vec<(u32, Vec<u8>)> = (0..13u64).map(|i| (w.open(service::INVOKE), encode(110 + i, &full_invoke()))).collect();
    let mut off = vec![0; 13];
    w.pour(&queued, &mut off);
    assert_eq!(off.iter().zip(&queued).filter(|(o, (_, b))| **o == b.len()).count(), 12, "{off:?}");
    assert_eq!(w.core.streams_state(), (14, 12, true));
    let held = w.core.stats.gathered_peak as usize;
    assert!(held > GATHER_MAX - (64 << 10) && held <= GATHER_MAX, "{held}");
    assert!(w.take().is_none());
    // The host call's result — most of a megabyte (the test's ring holds one) — is the
    // invocation's: it goes through all the same.
    let result = encode(100, &Frame::HostCallResult { call_id: 0, result: Ok(spark_proto::HostReply::Bytes(vec![7; 900 << 10])) });
    let mut done_at = vec![0];
    w.pour(&[(a, result.clone())], &mut done_at);
    assert_eq!(done_at[0], result.len());
    let (h, p) = w.take().expect("the result of the running invocation's host call");
    assert_eq!((h.kind, h.inv, h.a), (K_RESULT, 100, 0));
    assert!(p.len() > 900 << 10);
    let peak = w.core.stats.gathered_peak as usize;
    assert!(peak > GATHER_MAX && peak <= GATHER_MAX + INVOKE_FRAME_MAX, "the invocation's own frame is outside the bound: {peak}");
    // A result larger than a cell takes (a fetch of 5 MiB): the cell hears `TooLarge`, and the
    // broker keeps none of it.
    w.frame(100, &Frame::HostCall { call_id: 1, call: HostCall::Sleep { us: 5 } });
    w.run();
    let mut off5 = vec![0];
    w.pour(&[(a, encode(100, &Frame::HostCallResult { call_id: 1, result: Ok(spark_proto::HostReply::Bytes(vec![7; 5 << 20])) }))], &mut off5);
    let (h, p) = w.take().expect("the result, replaced");
    assert_eq!((h.kind, h.inv, h.a), (K_RESULT, 100, 1));
    let Xlate::Msgs(want) = frame_to_msgs(100, Frame::HostCallResult { call_id: 1, result: Err(spark_proto::ErrCode::TooLarge) }) else { panic!() };
    assert_eq!(p, want[0].1);
    assert_eq!(w.core.stats.gathered_peak as usize, peak);
    // The invocation ends: the others run one after the other, the thirteenth among them.
    w.frame(100, &done());
    w.pour(&queued, &mut off);
    for i in 0..13u64 {
        let (h, _) = w.take().unwrap_or_else(|| panic!("request {i}"));
        assert_eq!((h.kind, h.inv), (K_INVOKE, 110 + i));
        assert!(w.take().is_none());
        w.frame(110 + i, &done());
        w.pour(&queued, &mut off);
    }
    assert!(off.iter().zip(&queued).all(|(o, (_, b))| *o == b.len()));
    assert_eq!(w.core.streams_state(), (0, 0, false));
    assert_eq!(w.core.stats.streams_failed, 0);
}

#[test]
fn a_new_session_starts_without_the_old_ones_streams() {
    let mut w = World::new();
    let inv = w.open(service::INVOKE);
    w.send(inv, 91, &invoke(10));
    let _waiting = w.call(92, &Frame::Stats);
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    assert_eq!(w.core.streams_state(), (2, 1, true));
    // The connection is replaced: a session without streams this time (a gateway from before).
    let s = w.core.session_begin();
    assert!(!w.core.has_streams());
    assert_eq!(w.core.streams_state(), (0, 0, false));
    w.core.pump_in();
    assert_eq!(w.kinds(), [K_LINK_DOWN, K_SESSION]);
    w.ack(s);
    // The old invocation's last frame is not this session's: its id finds no stream — and on a
    // session without streams the manager's frames go to the line as they always did.
    struct All(Vec<u8>);
    impl Line for All {
        fn room(&mut self) -> usize {
            usize::MAX
        }
        fn send(&mut self, b: &[u8]) {
            self.0.extend_from_slice(b);
        }
    }
    let mut line = All(Vec::new());
    w.frame(0, &Frame::Hello { system: vec![], max_cells: 1 });
    w.core.pump_out(&mut line);
    assert_eq!(line.0, encode(0, &Frame::Hello { system: vec![], max_cells: 1 }));
    w.core.feed(&encode(0, &Frame::Stats), true).unwrap();
    w.core.pump_in();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv), (K_STATS, 0), "without streams the frames are numbered as they were");

    // And streams again: nothing of the two sessions before is left.
    let s = w.core.session_begin_streams();
    w.node = Mux::new(End::Responder, Config::default());
    w.gw = Mux::new(End::Initiator, Config::default());
    (w.got, w.ended, w.opened) = (BTreeMap::new(), BTreeSet::new(), Vec::new());
    w.run();
    assert_eq!(w.kinds(), [K_LINK_DOWN, K_SESSION]);
    w.frame(91, &done()); // written before the acknowledgement: the old session's
    w.ack(s);
    w.frame(0, &Frame::Hello { system: vec![], max_cells: 2 });
    w.run();
    assert_eq!(w.core.stats.frames_stale, 1);
    assert!(matches!(&w.frames(2)[..], [(0, Frame::Hello { max_cells: 2, .. })]));
    let sid = w.call(91, &Frame::Stats);
    w.run();
    assert_eq!(w.kinds(), [K_STATS]);
    w.frame(91, &stats_reply(1));
    w.run();
    assert_eq!(w.frames(sid), [(91, stats_reply(1))]);
}

#[test]
fn an_exchange_the_gateway_lets_go_of_is_still_done_and_leaves_nothing_behind() {
    let mut w = World::new();
    // Let go after the node has read the request: the answer has nowhere to go.
    let a = w.call(7, &Frame::Stats);
    w.run();
    assert_eq!(w.kinds(), [K_STATS]);
    w.gw.release(a);
    w.run();
    assert_eq!((w.core.streams_state().0, w.node.streams(), w.gw.streams()), (0, 1, 1), "only the node's own stream is left");
    w.frame(7, &stats_reply(1));
    w.run();
    assert_eq!(w.core.stats.frames_unrouted, 1);

    // Let go before the node has seen any of it: the request is still handed on.
    let b = w.call(8, &Frame::Undeploy { deploy: 3 });
    w.gw.release(b);
    w.run();
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv, h.a), (K_UNDEPLOY, 8, 3));
    assert_eq!((w.core.streams_state().0, w.node.streams(), w.gw.streams()), (0, 1, 1));

    // The number of an exchange that is over can be used again, and the session goes on.
    let c = w.call(7, &Frame::Stats);
    w.run();
    assert_eq!(w.kinds(), [K_STATS]);
    w.frame(7, &stats_reply(2));
    w.run();
    assert_eq!(w.frames(c), [(7, stats_reply(2))]);
    assert_eq!(w.core.stats.streams_failed, 0);
}

/// An answer of `n` bytes of body, told apart by `mark`.
fn response(mark: u8, n: usize) -> Frame {
    Frame::Response { head: vec![mark; 10], body: vec![mark; n] }
}

#[test]
fn a_stream_the_gateway_does_not_read_does_not_hold_the_answers_of_the_others() {
    let mut w = World::new();
    let slow = w.open(service::INVOKE);
    w.send(slow, 71, &invoke(100));
    let stats = w.call(72, &Frame::Stats);
    let next = w.open(service::INVOKE);
    w.send(next, 73, &invoke(10));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    // The gateway stops reading the invocation's stream; the cell answers with far more than
    // one window of it, and is done.
    w.deaf.insert(slow);
    for mark in 1..=3u8 {
        w.frame(71, &response(mark, 300_000));
        w.run();
    }
    w.frame(71, &done());
    w.run();
    // All of it has left the manager's ring, and the manager went on to what waited: the
    // exchange, and the next invocation.
    // (One window of it is in the stream's buffer here and one in the gateway's; the rest is kept.)
    assert!(w.core.stats.parked_peak > 300_000, "{}", w.core.stats.parked_peak);
    let seen: Vec<(u32, u64)> = core::iter::from_fn(|| w.take()).map(|(h, _)| (h.kind, h.inv)).collect();
    assert_eq!(seen, [(K_STATS, 72), (K_INVOKE, 73)]);
    w.frame(72, &stats_reply(72));
    w.frame(73, &response(9, 1000));
    w.frame(73, &done());
    w.run();
    assert_eq!(w.frames(stats), [(72, stats_reply(72))]);
    assert_eq!(w.frames(next), [(73, response(9, 1000)), (73, done())]);
    assert!(w.frames(slow).is_empty() && !w.ended.contains(&slow));
    assert_eq!(w.core.streams_state(), (1, 0, false), "only the stream that is not read is left");
    // The node's own word goes on its own stream past it as well.
    w.frame(0, &Frame::Hello { system: b"again".to_vec(), max_cells: 4 });
    w.run();
    let own = w.opened[0].0;
    assert_eq!(w.frames(own).len(), 2);
    // The gateway reads again: everything is there, whole and in its order, and the stream ends.
    w.deaf.clear();
    w.run();
    assert_eq!(w.frames(slow), [(71, response(1, 300_000)), (71, response(2, 300_000)), (71, response(3, 300_000)), (71, done())]);
    assert!(w.ended.contains(&slow));
    assert_eq!(w.core.streams_state(), (0, 0, false));
    assert_eq!((w.core.stats.frames_unrouted, w.core.stats.streams_stalled), (0, 0));
}

#[test]
fn a_stream_that_takes_none_of_its_answers_for_too_long_is_given_up() {
    let mut w = World::new();
    w.core.clock(1_000);
    let slow = w.open(service::INVOKE);
    w.send(slow, 81, &invoke(100));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    w.deaf.insert(slow);
    // More than is kept for streams that do not take their answers: the rest waits in the
    // manager's ring, and so does everything behind it.
    let mut sent = 0;
    while w.tx.put(&MsgHdr::new(K_FRAME, 0), &[&encode(81, &response(sent as u8, 700_000))]).unwrap() {
        sent += 1;
        w.run();
        assert!(sent < 20);
    }
    assert!(sent >= 6, "{sent}");
    assert!(w.core.stats.parked_peak as usize <= PARK_MAX);
    let stats = w.call(82, &Frame::Stats);
    w.run();
    assert!(w.take().is_none(), "the manager is in the invocation");
    // Time passes and the gateway still reads nothing of it.
    w.core.clock(1_000 + OUT_STALL_MS - 1);
    w.run();
    assert_eq!(w.core.stats.streams_stalled, 0);
    assert!(w.resets.is_empty());
    w.core.clock(1_000 + OUT_STALL_MS + 5_000);
    w.run();
    // The stream is over for the gateway, its invocation is cancelled at the manager, and what
    // was kept for it is gone; the ring is free again.
    assert_eq!(w.core.stats.streams_stalled, 1);
    assert_eq!(w.resets.remove(&slow), Some(mux::RESET_CANCEL));
    let (h, _) = w.take().unwrap();
    assert_eq!((h.kind, h.inv), (K_CANCEL, 81));
    assert!(w.take().is_none());
    assert_eq!(w.core.streams_state(), (1, 1, true), "the invocation holds the others until it is done");
    w.frame(81, &done());
    w.run();
    assert_eq!(w.kinds(), [K_STATS]);
    w.frame(82, &stats_reply(82));
    w.run();
    assert_eq!(w.frames(stats), [(82, stats_reply(82))]);
    assert_eq!(w.core.streams_state(), (0, 0, false));
    // A stream that is read slowly, but read, is not given up: the time counts from the last
    // byte it took. (The gateway's end lets the node send more for every half window read, so
    // "slowly" is half a window in that time at least.)
    let inv = w.open(service::INVOKE);
    w.send(inv, 83, &invoke(100));
    w.run();
    assert_eq!(w.kinds(), [K_INVOKE]);
    w.deaf.insert(inv);
    w.frame(83, &response(1, 600_000));
    w.frame(83, &done());
    w.run();
    let mut now = 40_000;
    let mut got = Vec::new();
    for _ in 0..40 {
        now += OUT_STALL_MS / 2;
        w.core.clock(now);
        // The gateway takes a little and stops again.
        let mut buf = vec![0u8; 140_000];
        if let Ok(Read::Bytes(n)) = w.gw.read(inv, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        w.run();
    }
    w.got.get_mut(&inv).unwrap().extend_from_slice(&got);
    w.deaf.clear();
    w.run();
    assert_eq!(w.frames(inv), [(83, response(1, 600_000)), (83, done())]);
    assert_eq!(w.core.stats.streams_stalled, 1);
}
