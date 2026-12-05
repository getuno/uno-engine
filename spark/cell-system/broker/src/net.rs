// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The broker on the network (docs/NET_PHASE2.md §5): TCP connections come from lwIP in the C half
//! (`net.c`); here they are authenticated and one of them becomes the session for the cell manager.
//!
//! The channel is `spark-link`: a Noise handshake with the keys built into this image, then AEAD
//! records. Two handshakes are known (docs/CONTROL_CHANNEL.md §3): `KK` with the node's static key
//! and the gateway's public key(s), and the older `NNpsk0` with one shared key. An image holds the
//! keys of either or both; message 1 is 64 bytes in both, and the one it was made for is found by
//! trying (`spark_link::accept`). Per connection:
//!
//! ```text
//!   Hello    collecting the 64 bytes of message 1. Nothing is sent. A message 1 that does not
//!            authenticate (no key, garbage, a scanner) closes the connection without a byte of
//!            answer; so does 5 s without a complete one. Trying `KK` costs Diffie-Hellmans: at
//!            most `KK_PER_S` such attempts a second, the rest are closed untried.
//!   Pending  message 2 sent (64 bytes for 64 received). The connection is not a session yet: a
//!            recorded message 1 gets this far and no further.
//!   Live     the peer's first record authenticated — only now does the connection displace the
//!            session before it (which gets a "displaced" record and an orderly close), and only
//!            now does anything it sends reach the frame decoder and, through it, the manager.
//! ```
//!
//! A record that fails authentication, a frame that does not decode, a reset: the session is over,
//! the manager is told (`K_LINK_DOWN`), the gateway connects again.
//!
//! Streams (docs/CONTROL_CHANNEL.md §5). On the invocation link the node offers `FEAT_MUX`; with a
//! gateway that offers it too the session's records are `REC_MUX` — frames of `spark-link`'s
//! multiplexer, one stream per exchange — and the core turns the streams into the manager's one
//! queue and back (`spark_bmsg::bridge::streams`). A gateway that does not offer it gets the one
//! frame stream as before. In a session with streams a broken rule of the multiplexer, or a data
//! record, ends the session; a frame that is not an exchange's ends only its stream.
//!
//! Two lines (docs/DATA_LINK.md §5). Connections from the link port are the gateway's **invocation
//! link**: one session, its frames go to the cell manager. Connections from the next port are its
//! **data link**: one session of its own, its frames go to the guardian PD over a ring pair of its
//! own (`Core::with_role(Role::Data)`: only `GuardianReq` and `Repl` are translated there). Same
//! key, same handshake, same lwIP; a [`Link`] per line, and the C half tags every connection with
//! the listener that took it (`bk_net_link`). A system without a guardian PD has no second line.

use super::*;
use alloc::boxed::Box;
use alloc::vec::Vec;
use spark_bmsg::Role;
use spark_link::accept::{Accept, Budget, Proto};
use spark_link::kk::{self, StaticKey};
use spark_link::mux::{self, Mux};
use spark_link::{self as sl, RecordBuf, Session};

unsafe extern "C" {
    fn bk_diag(p: *const u8, n: usize);
    fn bk_now_ms() -> u64;
    fn bk_entropy(out: *mut u8);
    fn bk_link_key(out: *mut u8) -> bool;
    fn bk_link_keys(node: *mut u8, gateways: *mut u8) -> i32;
    fn bk_boot_id() -> u64;
    fn bk_starts() -> u64;
    fn bk_net_conns() -> i32;
    fn bk_net_state(i: i32) -> i32;
    fn bk_net_gen(i: i32) -> u32;
    fn bk_net_link(i: i32) -> i32;
    fn bk_net_peer(i: i32, ip: *mut u8, port: *mut u16);
    fn bk_net_keep(i: i32);
    fn bk_net_read(i: i32, dst: *mut u8, cap: usize) -> usize;
    fn bk_net_rx_pending(i: i32) -> bool;
    fn bk_net_sndbuf(i: i32) -> usize;
    fn bk_net_write(i: i32, p: *const u8, n: usize) -> usize;
    fn bk_net_flush(i: i32);
    fn bk_net_close(i: i32);
    fn bk_net_finish(i: i32);
    fn bk_rings_guardian(to_gd: *mut usize, from_gd: *mut usize, cap: *mut usize) -> bool;
    fn bk_notify_guardian();
}

const C_FREE: i32 = 0;
const C_EOF: i32 = 2;
const C_DEAD: i32 = 3;
const MAX_CONNS: usize = 8;
/// The C half's tag of a connection: which listener took it.
const LINK_INVOCATION: i32 = 0;
const LINK_DATA: i32 = 1;
/// A connection has this long to become a session (each handshake step).
const HANDSHAKE_MS: u64 = 5_000;
/// Sealed bytes waiting for TCP beyond which pings are not answered (the peer is not reading).
const OUT_MAX: usize = 64 << 10;
/// Do not start a data record for less room than this: small records are mostly overhead.
const ROOM_MIN: usize = 4096;
/// At most one console line per this long for each reason a connection is refused (a scanner must
/// not flood the console, and must not hide a replay behind its noise); the counters in the line are
/// exact.
const REFUSED_LINE_MS: u64 = 10_000;
/// `KK` attempts a second, both lines together (CONTROL_CHANNEL §3.3): a message 1 costs two
/// Diffie-Hellmans before its first check, and the link port may be open to more than the
/// gateway's address (an image without `peer=`).
const KK_PER_S: u32 = 20;
/// And as many more only for the addresses the last sessions were made from: strangers who use
/// [`KK_PER_S`] up do not shut the gateway out when it reconnects (two lines, each dialled again
/// at most five times a second).
const KK_KNOWN_PER_S: u32 = 10;

/// TESTS ONLY (cargo feature `linktest`, never in an image for hardware): two more record kinds the
/// authenticated gateway can send — fault, hang — to check the restart by the manager. The record's
/// data is a delay in milliseconds (u32, little endian): the broker dies that much later, so that
/// the test can have a request running at that moment.
#[cfg(feature = "linktest")]
const REC_TEST_FAULT: u8 = 0x7e;
#[cfg(feature = "linktest")]
const REC_TEST_HANG: u8 = 0x7f;

pub(crate) fn diag(s: &str) {
    unsafe { bk_diag(s.as_ptr(), s.len()) };
}

/// One authenticated (or about to be) connection: the session keys, the record being received and
/// the sealed bytes TCP has not taken yet.
struct Chan {
    sess: Session,
    /// The handshake that made the session.
    proto: Proto,
    rec: RecordBuf,
    out: Vec<u8>,
    out_off: usize,
    /// The record counter ran out, or sealing failed: the session must end.
    failed: bool,
    /// The session's streams, when both hellos offered them.
    mux: Option<Box<Mux>>,
}

impl Chan {
    fn new(sess: Session, proto: Proto, streams: bool) -> Chan {
        let mux = streams.then(|| Box::new(Mux::new(mux::Role::Responder, mux::Config::default())));
        Chan { sess, proto, rec: RecordBuf::new(), out: Vec::new(), out_off: 0, failed: false, mux }
    }
    /// Hand as much of `out` to TCP as it takes now.
    fn flush(&mut self, i: i32) {
        while self.out_off < self.out.len() {
            let room = unsafe { bk_net_sndbuf(i) };
            let k = (self.out.len() - self.out_off).min(room).min(0x4000);
            if k == 0 || unsafe { bk_net_write(i, self.out[self.out_off..].as_ptr(), k) } != k {
                return;
            }
            self.out_off += k;
        }
        self.out.clear();
        self.out_off = 0;
    }
    fn seal(&mut self, kind: u8, data: &[u8]) {
        if self.sess.seal(kind, data, &mut self.out).is_err() {
            self.failed = true;
        }
    }
}

/// The session's connection as the place the manager's frames go: each `send` is one data record.
struct SecureLine<'a> {
    i: i32,
    chan: &'a mut Chan,
}
impl Line for SecureLine<'_> {
    fn room(&mut self) -> usize {
        self.chan.flush(self.i);
        if !self.chan.out.is_empty() || self.chan.failed {
            return 0;
        }
        let room = unsafe { bk_net_sndbuf(self.i) };
        if room < ROOM_MIN { 0 } else { (room - 2 - sl::TAG_LEN - 1).min(sl::MAX_DATA) }
    }
    fn send(&mut self, bytes: &[u8]) {
        self.chan.seal(sl::REC_DATA, bytes);
        self.chan.flush(self.i);
    }
    // no preamble: the handshake is the start of the stream
}

/// No session: nothing can be sent.
struct NoLine;
impl Line for NoLine {
    fn room(&mut self) -> usize {
        0
    }
    fn send(&mut self, _: &[u8]) {}
}

enum Stage {
    Idle,
    Hello { buf: [u8; sl::MSG1_LEN], n: usize },
    Pending(Box<Chan>),
}

struct Slot {
    cgen: u32,
    stage: Stage,
    deadline: u64,
}

struct Live {
    i: i32,
    cgen: u32,
    chan: Box<Chan>,
    /// When the last whole record came from the gateway.
    heard: u64,
    /// When the gateway was asked whether it is there (0: it is not being asked).
    asked: u64,
}

/// A session with streams: nothing from the gateway for this long, and it is asked whether it
/// is there (a ping; its end answers by itself, and speaks first when it hears nothing for half
/// as long). Nothing for as long again after that: the session is over — a gateway that
/// vanished without closing (its machine died, the path broke one way) does not hold the
/// session, the invocation running for it and what is kept for its streams for ever.
const GATEWAY_SILENT_MS: u64 = 10_000;

/// One line of the broker: the connections its listener took, at most one of them the session,
/// and the core that carries that session's frames to its PD.
struct Link {
    /// `LINK_INVOCATION` or `LINK_DATA`: the C half's tag of the connections that are ours.
    which: i32,
    /// How the console names this line.
    name: &'static str,
    core: Core,
    slots: [Slot; MAX_CONNS],
    cur: Option<Live>,
    /// Connections closed before they became a session: message 1 did not authenticate / the
    /// first record did not / the handshake took too long.
    bad_hello: u64,
    bad_first: u64,
    timeouts: u64,
    refused_said: u64,
    refused_line_at: [u64; 3],
    #[cfg(feature = "linktest")]
    test_at: Option<(u64, u8)>,
    /// The data line's rings, to start its core over when the ring breaks.
    rings: Option<DataRings>,
    /// When the guardian was last woken for its timers (data line only; `DATA_TICK_MS`).
    last_tick: u64,
}

/// The data line wakes the guardian PD this often while a session is up, so that its timers
/// (the copy's pings, reconnects, strict deadlines — DATA_LINK.md §5.2 (2)) run without a frame
/// to run on. Nothing on the invocation link; no session, no wake-ups.
const DATA_TICK_MS: u64 = 500;

/// The guardian PD's ring pair as the broker sees it (`bk_rings_guardian`).
struct DataRings {
    to_gd: usize,
    from_gd: usize,
    cap: usize,
    /// Cores built over these rings in this life of the broker (the first is 0).
    rebuilds: u64,
}

/// The keys of this image.
struct Keys {
    /// The shared key of `NNpsk0`, while the image still has one.
    psk: Option<[u8; sl::KEY_LEN]>,
    /// The node's static key and the gateway public keys accepted (the one in use, the next).
    kk: Option<(StaticKey, [[u8; 32]; kk::MAX_PEERS], usize)>,
}

struct Net {
    keys: Keys,
    /// The budget of `KK` attempts: [`KK_PER_S`] in any second, both lines together, and
    /// [`KK_KNOWN_PER_S`] for the addresses of the last sessions.
    budget: Budget,
    /// The invocation link, to the cell manager.
    inv: Link,
    /// The data link, to the guardian PD — when the system has one.
    data: Option<Link>,
}
static NET: SyncCell<Option<Net>> = SyncCell(UnsafeCell::new(None));

impl Link {
    fn new(which: i32, name: &'static str, core: Core) -> Link {
        Link {
            which,
            name,
            core,
            slots: core::array::from_fn(|_| Slot { cgen: 0, stage: Stage::Idle, deadline: 0 }),
            cur: None,
            bad_hello: 0,
            bad_first: 0,
            timeouts: 0,
            refused_said: 0,
            refused_line_at: [0; 3],
            #[cfg(feature = "linktest")]
            test_at: None,
            rings: None,
            last_tick: 0,
        }
    }
}

/// The data link's core over the guardian PD's ring pair. The positions of a ring are touched by
/// its writer only (the guardian is not stopped when the manager restarts this PD — it may be
/// in the middle of a `put`): the broker → guardian ring is ours, it is reset; the guardian →
/// broker ring is joined at its tail (`Reader::new_at_tail`: what the guardian wrote to the
/// previous life is skipped, its `Writer` goes on undisturbed). The ring generation — this
/// PD's start count and the cores built in this life — goes into the aux word of our ring: the
/// guardian reads it on every poll, a change means "the broker's side started over: new reader,
/// drop the session" (the synthetic `K_LINK_DOWN` of DATA_LINK.md §5 (3)). Session numbers start
/// above the generation, so an acknowledgement from a previous life never opens a new session.
fn data_core(r: &mut DataRings) -> Core {
    let generation = (unsafe { bk_starts() } << 16) | (r.rebuilds & 0xffff);
    // SAFETY: regions from the system description (bk_rings_guardian), mapped rw for the PD's life.
    let (mut w, rd) = unsafe { (Writer::new(r.to_gd as *mut u8, r.cap), Reader::new_at_tail(r.from_gd as *mut u8, r.cap)) };
    w.reset();
    unsafe { core::ptr::write_volatile((r.to_gd + spark_bmsg::OFF_AUX) as *mut u64, generation) };
    Core::new(w, rd, 4 + spark_proto::DATA_FRAME_MAX).with_role(Role::Data).with_session_base(generation << 32)
}

/// The data line, if the system has a guardian PD.
fn start_data() -> Option<Link> {
    let (mut to_gd, mut from_gd, mut cap): (usize, usize, usize) = (0, 0, 0);
    if !unsafe { bk_rings_guardian(&mut to_gd, &mut from_gd, &mut cap) } {
        return None;
    }
    let mut rings = DataRings { to_gd, from_gd, cap, rebuilds: 0 };
    let mut link = Link::new(LINK_DATA, "broker: data link", data_core(&mut rings));
    link.rings = Some(rings);
    Some(link)
}

#[unsafe(no_mangle)]
pub extern "C" fn broker_net_start() {
    let core = start();
    let data = start_data();
    let mut psk = [0u8; sl::KEY_LEN];
    let psk = unsafe { bk_link_key(psk.as_mut_ptr()) }.then_some(psk);
    let (mut node, mut gws) = ([0u8; 32], [[0u8; 32]; kk::MAX_PEERS]);
    let n = (unsafe { bk_link_keys(node.as_mut_ptr(), gws.as_mut_ptr().cast()) }).clamp(0, kk::MAX_PEERS as i32) as usize;
    let kk = (n > 0).then(|| (StaticKey::take(&mut node), gws, n));
    diag(&match (&kk, &psk) {
        (Some((_, _, n)), Some(_)) => alloc::format!("broker: link handshakes: KK ({n} gateway key(s)) and NNpsk0 (shared key)"),
        (Some((_, _, n)), None) => alloc::format!("broker: link handshakes: KK only ({n} gateway key(s))"),
        (None, Some(_)) => alloc::format!("broker: link handshakes: NNpsk0 (shared key)"),
        (None, None) => alloc::format!("broker: link handshakes: NONE - this image has no link key, no gateway can connect"),
    });
    let (keys, budget) = (Keys { psk, kk }, Budget::with_reserve(KK_PER_S, KK_KNOWN_PER_S));
    unsafe { *NET.0.get() = Some(Net { keys, budget, inv: Link::new(LINK_INVOCATION, "broker", core), data }) };
    let starts = unsafe { bk_starts() };
    if starts > 1 {
        diag(&alloc::format!("broker: started again (start {starts} since boot)"));
    }
}

impl Link {
    /// Act on a record of the live session. `Ok(true)`: notify the PD. `Err`: the session is
    /// over, and why.
    fn on_record(&mut self, r: Rec, data: &[u8]) -> Result<bool, &'static str> {
        let Some(live) = self.cur.as_mut() else { return Ok(false) };
        match r {
            Rec::Data => {
                if live.chan.mux.is_some() {
                    return Err("a data record in a session with streams");
                }
                if self.core.feed(data, true).is_err() {
                    return Err("a frame that does not decode");
                }
            }
            Rec::Mux => {
                // `open_record` gives this only for a session with streams.
                let Some(mux) = live.chan.mux.as_mut() else { return Ok(false) };
                if let Err(v) = mux.on_frame(data) {
                    diag(&alloc::format!("{}: streams: {}", self.name, v.0));
                    return Err("the gateway broke the rules of the streams");
                }
                // A turn after every frame: frames reach the manager in their order on the wire.
                let notify = self.core.streams_turn(mux);
                // The turn may have refused one stream too many to refuse.
                if let Some(v) = mux.violation() {
                    diag(&alloc::format!("{}: streams: {}", self.name, v.0));
                    return Err("the gateway broke the rules of the streams");
                }
                return Ok(notify);
            }
            Rec::Ping(echo, n) => {
                if live.chan.out.len() - live.chan.out_off < OUT_MAX {
                    live.chan.seal(sl::REC_PONG, &echo[..n]);
                }
            }
            Rec::Other => {}
            #[cfg(feature = "linktest")]
            Rec::Test(kind, ms) => self.test_at = Some((unsafe { bk_now_ms() } + ms, kind)),
        }
        Ok(false)
    }

    /// The round of a session with streams. Records are read as they come: what holds the
    /// gateway back is each stream's window, not this loop (a stream whose frames the manager
    /// has no room for stops being read by the core, its window fills). Then the multiplexer's
    /// frames go out, one record each, as far as TCP takes them — and since a frame that has gone
    /// makes room for the manager's next, turns and frames alternate until neither moves.
    /// `Some`: the session is over, and why.
    fn streams_round(&mut self, i: i32, now: u64, data: &mut Vec<u8>, notify: &mut bool) -> Option<&'static str> {
        // The core's clock: a stream that takes none of its answers is given up by it.
        self.core.clock(now);
        loop {
            let live = self.cur.as_mut()?;
            match fill_record(i, &mut live.chan) {
                Ok(true) => (live.heard, live.asked) = (now, 0),
                Ok(false) => break,
                Err(_) => return Some("not a record of the channel"),
            }
            match open_record(&mut live.chan, data) {
                Ok(r) => match self.on_record(r, data) {
                    Ok(n) => *notify |= n,
                    Err(why) => return Some(why),
                },
                Err(_) => return Some("a record that fails authentication"),
            }
        }
        let live = self.cur.as_mut()?;
        // Is the gateway there? Asked only after everything that had come was read, and the
        // answer is waited for from the asking: a node that did not run for a while does not
        // take its own silence for the gateway's.
        if live.asked != 0 {
            if now.saturating_sub(live.asked) >= GATEWAY_SILENT_MS {
                return Some("nothing from the gateway: it does not answer");
            }
        } else if now.saturating_sub(live.heard) >= GATEWAY_SILENT_MS {
            live.chan.seal(sl::REC_PING, &now.to_le_bytes());
            live.asked = now.max(1);
        }
        let mut mux = live.chan.mux.take()?;
        let mut frame = Vec::new();
        loop {
            *notify |= self.core.streams_turn(&mut mux);
            let mut sent = false;
            loop {
                live.chan.flush(i);
                if !live.chan.out.is_empty() || live.chan.failed {
                    break;
                }
                let room = unsafe { bk_net_sndbuf(i) };
                if room < ROOM_MIN {
                    break;
                }
                frame.clear();
                if !mux.next_frame(&mut frame, (room - 2 - sl::TAG_LEN - 1).min(sl::MAX_DATA)) {
                    break;
                }
                live.chan.seal(sl::REC_MUX, &frame);
                sent = true;
            }
            if !sent {
                break;
            }
        }
        live.chan.mux = Some(mux);
        None
    }

    fn refused(&mut self, now: u64, i: i32, reason: usize, why: &str) {
        let total = self.bad_hello + self.bad_first + self.timeouts;
        if now < self.refused_line_at[reason] {
            return;
        }
        self.refused_line_at[reason] = now + REFUSED_LINE_MS;
        diag(&alloc::format!(
            "{}: connection from {} closed without an answer: {why} ({} such since the last line; no key {}, no proof {}, too slow {})",
            self.name,
            peer(i),
            total - self.refused_said,
            self.bad_hello,
            self.bad_first,
            self.timeouts
        ));
        self.refused_said = total;
    }

    /// Connections of this line that are not the session: handshakes. Returns the slot that has
    /// just proved itself, with its first record.
    fn handshakes(&mut self, keys: &Keys, budget: &mut Budget, now: u64, conns: i32, data: &mut Vec<u8>) -> Option<(i32, Box<Chan>, Rec)> {
        for i in 0..conns {
            let (st, g) = unsafe { (bk_net_state(i), bk_net_gen(i)) };
            if st != C_FREE && unsafe { bk_net_link(i) } != self.which {
                continue; // the other line's connection
            }
            if self.cur.as_ref().is_some_and(|c| c.i == i && c.cgen == g) {
                continue;
            }
            let slot = &mut self.slots[i as usize];
            if st == C_FREE {
                slot.stage = Stage::Idle;
                continue;
            }
            if g != slot.cgen {
                // a new connection in this slot
                slot.cgen = g;
                slot.stage = Stage::Hello { buf: [0; sl::MSG1_LEN], n: 0 };
                slot.deadline = now + HANDSHAKE_MS;
            }
            let mut close: Option<(usize, &str)> = None;
            let mut quiet = false;
            let mut proved = None;
            match &mut slot.stage {
                Stage::Idle => quiet = true, // closed here already; the C half still has it
                Stage::Hello { buf, n } => {
                    *n += unsafe { bk_net_read(i, buf[*n..].as_mut_ptr(), sl::MSG1_LEN - *n) };
                    if *n == sl::MSG1_LEN {
                        // Mixed with the key of the handshake that answers before it is used.
                        let mut raw = [0u8; 32];
                        unsafe { bk_entropy(raw.as_mut_ptr()) };
                        let cfg = Accept {
                            kk: keys.kk.as_ref().map(|(node, gws, n)| (node, &gws[..*n])),
                            psk: keys.psk.as_ref(),
                            line: if self.which == LINK_DATA { kk::LINE_DATA } else { kk::LINE_CONTROL },
                            // Streams on the invocation link, with a gateway that offers them too.
                            // The data line is one stream of frames (DATA_LINK.md §5).
                            features: if self.which == LINK_INVOCATION { sl::FEAT_MUX } else { 0 },
                            boot_id: unsafe { bk_boot_id() }.to_le_bytes(),
                        };
                        match sl::accept::accept(&cfg, buf, &raw, || budget.take_from(now, peer_ip(i))) {
                            Ok(a) => {
                                if unsafe { bk_net_write(i, a.msg2.as_ptr(), a.msg2.len()) } == a.msg2.len() {
                                    unsafe { bk_net_flush(i) };
                                    slot.stage = Stage::Pending(Box::new(Chan::new(a.session, a.proto, a.features & sl::FEAT_MUX != 0)));
                                    slot.deadline = now + HANDSHAKE_MS;
                                } else {
                                    quiet = true;
                                }
                            }
                            Err(sl::Error::Exhausted) => {
                                self.bad_hello += 1;
                                close = Some((0, "its first message is not for the shared key, and the node's keys are tried for strangers at most 20 times a second"));
                            }
                            Err(_) => {
                                self.bad_hello += 1;
                                close = Some((0, "its first message does not authenticate (no link key)"));
                            }
                        }
                    }
                }
                Stage::Pending(chan) => match fill_record(i, chan).and_then(|whole| {
                    if whole { open_record(chan, data).map(Some) } else { Ok(None) }
                }) {
                    Ok(Some(rec)) => {
                        if let Stage::Pending(chan) = core::mem::replace(&mut slot.stage, Stage::Idle) {
                            proved = Some((i, chan, rec));
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.bad_first += 1;
                        close = Some((1, "it repeated a handshake but does not hold the session keys (a replay)"));
                    }
                },
            }
            if proved.is_some() {
                return proved;
            }
            if close.is_none() && !quiet {
                if st == C_DEAD || (st == C_EOF && !unsafe { bk_net_rx_pending(i) }) {
                    quiet = true; // the peer went away by itself
                } else if now >= slot.deadline {
                    self.timeouts += 1;
                    close = Some((2, "no complete handshake within 5 s"));
                }
            }
            if let Some((reason, why)) = close {
                self.refused(now, i, reason, why);
            }
            if close.is_some() || quiet {
                self.slots[i as usize].stage = Stage::Idle;
                unsafe { bk_net_close(i) };
            }
        }
        None
    }

    /// One round of this line. `true`: notify its PD (a message for it, or room it waited for).
    fn poll(&mut self, keys: &Keys, budget: &mut Budget) -> bool {
        let now = unsafe { bk_now_ms() };
        if self.core.broken {
            if let Some(r) = self.rings.as_mut() {
                // A ring position that cannot be (the guardian published a stale one, or worse):
                // the manager restarts this PD only for its own rings, so the data line heals
                // itself — a new core, a new generation in the aux word, the session over.
                r.rebuilds += 1;
                self.core = data_core(r);
                diag(&alloc::format!("{}: ring broken: started over (core {} of this life)", self.name, r.rebuilds + 1));
                self.end("the ring to the guardian broke");
                return true;
            }
        }
        #[cfg(feature = "linktest")]
        if let Some((at, kind)) = self.test_at {
            if now >= at {
                test_record(kind);
            }
        }
        let conns = (unsafe { bk_net_conns() } as usize).min(MAX_CONNS) as i32;
        let mut notify = false;
        if self.rings.is_some() && self.core.established() && now - self.last_tick >= DATA_TICK_MS {
            self.last_tick = now;
            notify = true;
        }
        let mut data = Vec::new();

        // A connection that has just proved it holds the key is the session from here on.
        while let Some((i, chan, first)) = self.handshakes(keys, budget, now, conns, &mut data) {
            if let Some(mut old) = self.cur.take() {
                old.chan.seal(sl::REC_CLOSE, &[sl::CLOSE_DISPLACED]);
                old.chan.flush(old.i);
                unsafe { bk_net_finish(old.i) };
                diag(&alloc::format!("{}: session over: displaced by a newer authenticated connection", self.name));
            }
            let g = unsafe { bk_net_gen(i) };
            unsafe { bk_net_keep(i) };
            // Its address is the gateway's: it keeps a way in through a flood of strangers.
            budget.proved(peer_ip(i));
            let over = match chan.proto {
                Proto::Kk { key } => alloc::format!("KK, gateway key {key}"),
                Proto::Nnpsk0 => alloc::string::String::from("NNpsk0"),
            };
            let streams = chan.mux.is_some();
            self.cur = Some(Live { i, cgen: g, chan, heard: now, asked: 0 });
            let s = if streams { self.core.session_begin_streams() } else { self.core.session_begin() };
            let with = if streams { ", with streams" } else { "" };
            diag(&alloc::format!("{}: session {s} from {} (authenticated) over {over}{with}", self.name, peer(i)));
            if let Err(why) = self.on_record(first, &data) {
                self.end(why);
            }
            notify = true;
        }

        let Some((i, g)) = self.cur.as_ref().map(|c| (c.i, c.cgen)) else {
            // No session: what the PD still writes belongs to one that is over. It is taken out
            // of the ring (and dropped by the core) so that the PD never waits for room.
            notify |= self.core.pump_out(&mut NoLine);
            return notify | self.core.pump_in();
        };
        let alive = |i: i32| unsafe { bk_net_state(i) != C_DEAD && bk_net_state(i) != C_FREE && bk_net_gen(i) == g };
        let mut over: Option<&'static str> = None;
        if alive(i) && self.core.has_streams() {
            over = self.streams_round(i, now, &mut data, &mut notify);
            let live = self.cur.as_mut().unwrap();
            live.chan.flush(i);
            unsafe { bk_net_flush(i) };
            if over.is_none() && live.chan.failed {
                over = Some("the record counter ran out");
            }
        } else if alive(i) {
            {
                let live = self.cur.as_mut().unwrap();
                notify |= self.core.pump_out(&mut SecureLine { i, chan: &mut live.chan });
            }
            loop {
                notify |= self.core.pump_in();
                if !self.core.want_input() {
                    break;
                }
                let live = self.cur.as_mut().unwrap();
                match fill_record(i, &mut live.chan) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        over = Some("not a record of the channel");
                        break;
                    }
                }
                match open_record(&mut live.chan, &mut data) {
                    Ok(r) => match self.on_record(r, &data) {
                        Ok(n) => notify |= n,
                        Err(why) => {
                            over = Some(why);
                            break;
                        }
                    },
                    Err(_) => {
                        over = Some("a record that fails authentication");
                        break;
                    }
                }
            }
            notify |= self.core.pump_in();
            let live = self.cur.as_mut().unwrap();
            live.chan.flush(i);
            unsafe { bk_net_flush(i) };
            if over.is_none() && live.chan.failed {
                over = Some("the record counter ran out");
            }
        }
        if over.is_none() && !alive(i) {
            over = Some("connection lost");
        }
        if over.is_none() && unsafe { bk_net_state(i) == C_EOF && !bk_net_rx_pending(i) } {
            over = Some("closed by the gateway");
        }
        if let Some(why) = over {
            self.end(why);
            notify = true;
        }
        notify
    }

    /// The session is over: drop the connection, tell the PD.
    fn end(&mut self, why: &str) {
        if let Some(live) = self.cur.take() {
            diag(&alloc::format!("{}: session over: {why}", self.name));
            unsafe { bk_net_close(live.i) };
            self.core.link_down();
            self.core.pump_in();
        }
    }
}

/// Called by the C half after every batch of packets and timer tick, and when a PD signals.
#[unsafe(no_mangle)]
pub extern "C" fn broker_net_poll() {
    let Some(n) = (unsafe { (*NET.0.get()).as_mut() }) else { return };
    if n.inv.poll(&n.keys, &mut n.budget) {
        unsafe { bk_notify_mgr() };
    }
    if let Some(d) = n.data.as_mut() {
        if d.poll(&n.keys, &mut n.budget) {
            unsafe { bk_notify_guardian() };
        }
    }
}

fn peer_ip(i: i32) -> [u8; 4] {
    let (mut ip, mut port) = ([0u8; 4], 0u16);
    unsafe { bk_net_peer(i, ip.as_mut_ptr(), &mut port) };
    ip
}

fn peer(i: i32) -> alloc::string::String {
    let (mut ip, mut port) = ([0u8; 4], 0u16);
    unsafe { bk_net_peer(i, ip.as_mut_ptr(), &mut port) };
    alloc::format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)
}

/// What one received record asks for.
enum Rec {
    Data,
    /// A frame of the multiplexer (a session with streams only).
    Mux,
    Ping([u8; 8], usize),
    Other,
    #[cfg(feature = "linktest")]
    Test(u8, u64),
}

/// Open the complete record in `chan.rec`; the data of a data record, or the frame of a record of
/// streams, goes to `data`.
fn open_record(chan: &mut Chan, data: &mut Vec<u8>) -> Result<Rec, sl::Error> {
    let body = chan.rec.body().ok_or(sl::Error::Format)?;
    let (kind, d) = chan.sess.open(body)?;
    let r = match kind {
        sl::REC_DATA => {
            data.clear();
            data.extend_from_slice(d);
            Rec::Data
        }
        // Only where both hellos offered streams; anywhere else a kind this session does not know.
        sl::REC_MUX if chan.mux.is_some() => {
            data.clear();
            data.extend_from_slice(d);
            Rec::Mux
        }
        sl::REC_PING => {
            let mut echo = [0u8; 8];
            let n = d.len().min(8);
            echo[..n].copy_from_slice(&d[..n]);
            Rec::Ping(echo, n)
        }
        #[cfg(feature = "linktest")]
        REC_TEST_FAULT | REC_TEST_HANG => {
            let mut ms = [0u8; 4];
            let n = d.len().min(4);
            ms[..n].copy_from_slice(&d[..n]);
            Rec::Test(kind, u32::from_le_bytes(ms) as u64)
        }
        _ => Rec::Other, // a pong, or a kind from a newer gateway: ignored
    };
    chan.rec.clear();
    Ok(r)
}

/// Read into the connection's record buffer. `Ok(true)`: a whole record is there.
fn fill_record(i: i32, chan: &mut Chan) -> Result<bool, sl::Error> {
    let mut tmp = [0u8; 2048];
    loop {
        let want = chan.rec.want();
        if want == 0 {
            return Ok(true);
        }
        let k = unsafe { bk_net_read(i, tmp.as_mut_ptr(), want.min(tmp.len())) };
        if k == 0 {
            return Ok(false);
        }
        chan.rec.push(&tmp[..k])?;
    }
}

#[cfg(feature = "linktest")]
fn test_record(kind: u8) {
    if kind == REC_TEST_FAULT {
        diag("broker: TEST: faulting on the gateway's request");
        unsafe { core::ptr::write_volatile(8 as *mut u64, 0) };
    }
    diag("broker: TEST: hanging on the gateway's request");
    loop {
        core::hint::spin_loop();
    }
}
