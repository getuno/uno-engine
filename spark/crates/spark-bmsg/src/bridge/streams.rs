// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A session with streams, the node's side (docs/CONTROL_CHANNEL.md §5.6).
//!
//! The gateway opens a stream of `spark-link`'s multiplexer for every exchange and numbers the
//! exchange itself: every frame of a stream carries the same non-zero id. Behind the broker there
//! is still one manager that takes one message at a time, so this is where many streams become one
//! queue and one queue of answers becomes many streams again:
//!
//! * **In.** Each stream gathers its own frames. A whole frame waits for its turn — in the order
//!   the frames were completed on the wire — and is then translated exactly as on a link without
//!   streams; every message it becomes carries the exchange's id (`inv`).
//! * **Out.** The manager writes the id of the request into its answer; the answer goes to the
//!   stream that id came on. A frame with id 0 is the node's own word (`Hello`): it goes to the
//!   stream the node opens itself (`REPORT`). An answer whose stream is gone (its gateway stopped
//!   waiting) is dropped.
//! * **One invocation at a time.** While the manager runs an invocation it reads nothing but that
//!   invocation's host-call results (anything else it would drop), so from an `Invoke` until its
//!   `Done` only frames of that invocation's stream are let through; the others wait here. An
//!   upload is not an invocation: its chunks go to the manager between other exchanges.
//! * **One upload at a time.** The manager stages one artifact; of several `BULK` streams only
//!   one is read until it is over, the others wait in their windows.
//! * **Ends.** The node finishes its side of a stream when the exchange is over: after `Done` on an
//!   invocation's stream, after an answer once the gateway has finished its side on any other, at
//!   the gateway's end on a stream of settings (no answers there). A stream the gateway resets
//!   takes its invocation with it (`K_CANCEL`).
//!
//! A frame that is not an exchange's — id 0, another id than the stream's first, an id in use, a
//! frame the stream's service does not carry, one that does not decode or is too large — ends its
//! stream (`RESET_ERROR`), not the session: the session is authenticated, and a gateway that is
//! newer than the node may know frames the node does not.
//!
//! Settings. The stream of settings (`CONFIG`) is the one stream on which the gateway says many
//! things without waiting for an answer, and what it says there must be in force before the
//! exchanges it starts afterwards (a grant, then the request that needs it). So that stream is
//! read ahead of its turn: every whole frame of it takes its place in the order at once, in
//! front of whatever is completed on the wire after it — up to [`SETTINGS_MAX`] waiting. Beyond
//! that the rest stands in the stream's window, and takes its place right behind the stream's
//! last waiting frame when there is room again: settings never fall behind an exchange that was
//! started after them, however many of them there are.
//!
//! Answers that are not taken. The manager's frames come out of one ring, in one order; a
//! stream takes what fits its buffer (one window) and no more until its gateway has read. A
//! frame that does not fit steps aside — the rest of it is kept here for its stream
//! ([`PARK_MAX`] for all streams together) — so that the answers of the other streams behind it
//! in the ring go on. The `Done` of an invocation frees the manager for the next one when it
//! leaves the ring, not when its stream has taken it. Only when there is no room to keep more
//! does a frame wait in the ring, and all behind it. A stream that takes nothing of what waits
//! for it for [`OUT_STALL_MS`] is given up (`RESET_CANCEL`; its invocation, if it still runs,
//! is cancelled): a gateway that does not read one stream costs the others that long at most.
//!
//! Memory. Any other stream holds at most one frame beyond its window: the one being gathered or
//! waiting for its turn. All of them together hold at most [`GATHER_MAX`] of such frames — a
//! frame that does not fit waits in its window until others have gone. Outside that count:
//!
//! * The frames of the invocation that is running. They are the only ones the manager takes
//!   until its `Done`; if they had to wait for room held by frames that wait for that `Done`,
//!   nothing would ever move again. So its stream is always read (one frame at a time, of
//!   [`INVOKE_FRAME_MAX`] at most).
//! * A frame of an invocation that no cell could take ([`INVOKE_FRAME_MAX`]: a request or a
//!   host call's result of more than the mailbox). Its size is its first four bytes: it is read
//!   past, not kept, and answered as the same frame gathered whole would have been — the request
//!   refused, the result replaced by `TooLarge` for the cell.
//! * The settings, which have their own bound ([`SETTINGS_MAX`]).

use super::*;
use alloc::collections::BTreeMap;
use spark_link::mux::{self, Event, Mux, Read, service};
use spark_proto::Frame;

/// The largest frame on a stream of settings or of a short exchange (the largest the gateway
/// sends there are an app's sealed secrets and its timers, 256 KiB each).
const SMALL_FRAME_MAX: usize = 4 + (1 << 20);
/// The largest frame of an upload: one chunk (the gateway cuts them at 256 KiB; a message to the
/// manager holds [`CHUNK_MAX`]).
const BULK_FRAME_MAX: usize = 4 + CHUNK_MAX + 4096;
/// The largest frame of an invocation that is kept: an `Invoke` a cell's mailbox takes
/// ([`CELL_MSG_MAX`]) or a host call's result ([`RESULT_MAX`], the larger of the two), with room
/// for what the frame adds to either. A larger one is read past (see the module's words on memory).
const INVOKE_FRAME_MAX: usize = 4 + RESULT_MAX + 4096;
const _: () = assert!(RESULT_MAX >= CELL_MSG_MAX);
/// Bytes of the gateway's frames held at once, gathered or waiting for their turn: the eight
/// invocations a gateway has across at once, a chunk of an upload and a few short exchanges, each
/// of the largest size.
const GATHER_MAX: usize = 12 << 20;
/// Bytes of settings held at once, gathered or waiting for their turn (two of the largest; a
/// grant is some thirty bytes).
const SETTINGS_MAX: usize = 2 * SMALL_FRAME_MAX;
/// Bytes of answers kept for streams that do not take them now (see the module's words).
const PARK_MAX: usize = 4 << 20;
/// A stream that takes nothing of the answers that wait for it for this long is given up.
const OUT_STALL_MS: u64 = 30_000;
/// Bytes of a frame that say where it goes: the header and the first byte after it.
const HEAD: usize = spark_proto::HDR + 1;
/// Bytes kept of a frame that is read past: enough to answer it (its id, its kind, and the
/// number of the host call it is the result of).
const SKIM: usize = HEAD + 10;

struct St {
    service: u8,
    /// The exchange's number: the id of the stream's first frame.
    id: Option<u64>,
    head: [u8; 4],
    head_len: usize,
    /// The whole length of the frame being gathered; 0: none.
    total: usize,
    /// Bytes of it read from the stream so far.
    got: usize,
    /// Bytes of this stream counted in `gathered` (of settings: in `settings`): the frame being
    /// gathered and those waiting. None of a frame that is read past ([`St::skim`]).
    held: usize,
    /// The frame being gathered is larger than any cell takes: only its first bytes are kept.
    skim: bool,
    buf: Vec<u8>,
    /// Whole frames waiting for their turn to the manager, each with its bytes in `held`. One at
    /// most, but on a stream of settings.
    waiting: VecDeque<(Frame, usize)>,
    /// A stream of settings whose window holds what the bound did not let it gather: what it
    /// gathers until it has caught up takes its place behind the stream's last waiting frame.
    late: bool,
    /// The stream's request was refused here: nothing more is read, its answer is on the way.
    refused: bool,
    /// What came on the stream after the frames that wait is not an exchange: nothing more is
    /// read, and the stream ends ([`Core::fail`]) once they have been handed on.
    bad: bool,
    /// Frames of this stream handed on so far.
    frames: u64,
    /// Answers forwarded since the stream's last frame was handed on.
    answers: u32,
    /// The gateway finished its side and all of it was read.
    ended: bool,
    /// The gateway let the stream go: it reads no answer.
    left: bool,
}

/// Answers that wait for room on a stream, in their order.
struct Park {
    /// The rest of each frame, and whether it is a `Done`.
    q: VecDeque<(Vec<u8>, bool)>,
    /// Bytes of the first of them that the stream has taken.
    off: usize,
    /// When (ms; 0 with no clock) the stream last took any of them, or they began to wait.
    since: u64,
}

impl Park {
    fn bytes(&self) -> usize {
        self.q.iter().map(|(b, _)| b.len()).sum::<usize>() - self.off
    }
}

/// Where the frame being forwarded goes.
#[derive(Clone, Copy)]
enum Out {
    /// Between frames.
    Idle,
    To { sid: u32, id: u64, done: bool },
    /// Nowhere: its stream is gone.
    Drop { id: u64, done: bool },
}

pub(super) struct Demux {
    streams: BTreeMap<u32, St>,
    /// Which stream an exchange's answers go to.
    ids: BTreeMap<u64, u32>,
    /// The streams of the whole frames that wait, one entry a frame, in their order: that in
    /// which the frames were completed on the wire.
    ready: VecDeque<u32>,
    /// The invocation the manager is running: its id, and its stream while that is still there.
    invoking: Option<(u64, Option<u32>)>,
    /// The upload stream being read.
    bulk_turn: Option<u32>,
    /// The stream the node opened for its own frames.
    report: Option<u32>,
    gathered: usize,
    /// As `gathered`, of the streams of settings.
    settings: usize,
    /// Answers kept for the streams that did not take them at once, and their bytes together.
    parks: BTreeMap<u32, Park>,
    parked: usize,
    /// The frame at the head of the manager's ring waits for room on this stream, since then
    /// (ms): there was no room to keep it either.
    blocked: Option<(u32, u64)>,
    out: Out,
    /// The first byte of an encoded `Done`, `Invoke`, `HostCallResult`.
    done_tag: u8,
    invoke_tag: u8,
    result_tag: u8,
    /// Something moved in this round of the turn: go round again.
    moved: bool,
}

impl Demux {
    fn new() -> Demux {
        let tag = |f: &Frame| spark_proto::encode(0, f)[spark_proto::HDR];
        let invoke = Frame::Invoke { deploy: 0, limits: spark_proto::InvokeLimits { cpu_us: 0, wall_us: 0, mem_bytes: 0 }, seed: [0; 32], realtime_ns: 0, env: Vec::new(), head: Vec::new(), body: Vec::new() };
        Demux {
            streams: BTreeMap::new(),
            ids: BTreeMap::new(),
            ready: VecDeque::new(),
            invoking: None,
            bulk_turn: None,
            report: None,
            gathered: 0,
            settings: 0,
            parks: BTreeMap::new(),
            parked: 0,
            blocked: None,
            out: Out::Idle,
            done_tag: tag(&Frame::Done { outcome: spark_proto::Outcome::Ok, usage: spark_proto::Usage::default() }),
            invoke_tag: tag(&invoke),
            result_tag: tag(&Frame::HostCallResult { call_id: 0, result: Err(spark_proto::ErrCode::TooLarge) }),
            moved: false,
        }
    }

    /// The stream is over here. Returns the invocation to cancel at the manager, if it was that
    /// invocation's stream and the invocation is still running.
    fn forget(&mut self, sid: u32) -> Option<u64> {
        let st = self.streams.remove(&sid)?;
        if st.service == service::CONFIG {
            self.settings -= st.held;
        } else {
            self.gathered -= st.held;
        }
        self.unwait(sid);
        if let Some(id) = st.id {
            self.ids.remove(&id);
        }
        self.ready.retain(|s| *s != sid);
        if self.bulk_turn == Some(sid) {
            self.bulk_turn = self.streams.iter().find(|(_, s)| s.service == service::BULK).map(|(k, _)| *k);
        }
        self.moved = true;
        match self.invoking {
            Some((id, Some(s))) if s == sid => {
                self.invoking = Some((id, None));
                Some(id)
            }
            _ => None,
        }
    }

    /// Nothing waits for stream `sid` any more: it is gone. Returns how many frames went nowhere.
    fn unwait(&mut self, sid: u32) -> u64 {
        if self.blocked.is_some_and(|(s, _)| s == sid) {
            self.blocked = None;
        }
        match self.parks.remove(&sid) {
            Some(p) => {
                self.parked -= p.bytes();
                p.q.len() as u64
            }
            None => 0,
        }
    }

    /// The node's own stream is gone (the next word of the node opens another).
    fn report_gone(&mut self, sid: u32) {
        if self.report == Some(sid) {
            self.report = None;
            self.unwait(sid);
        }
    }

    /// Where a frame of the manager (or of the broker itself) goes, by its first bytes.
    fn route(&mut self, mux: &mut Mux, head: &[u8]) -> Out {
        if head.len() < HEAD {
            return Out::Drop { id: 0, done: false };
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&head[6..14]);
        let id = u64::from_le_bytes(id);
        let done = head[spark_proto::HDR] == self.done_tag;
        match self.ids.get(&id) {
            Some(&sid) => Out::To { sid, id, done },
            // The node's own word: on the stream the node opens.
            None if id == 0 => {
                if self.report.is_none() {
                    self.report = mux.open(service::REPORT, false).ok();
                }
                match self.report {
                    Some(sid) => Out::To { sid, id, done: false },
                    None => Out::Drop { id, done: false },
                }
            }
            None => Out::Drop { id, done },
        }
    }

}

impl St {
    fn new(service: u8) -> St {
        St {
            service,
            id: None,
            head: [0; 4],
            head_len: 0,
            total: 0,
            got: 0,
            held: 0,
            skim: false,
            buf: Vec::new(),
            waiting: VecDeque::new(),
            late: false,
            refused: false,
            bad: false,
            frames: 0,
            answers: 0,
            ended: false,
            left: false,
        }
    }
}

impl Core {
    /// [`Core::session_begin`] for a session in which both ends have streams. From here on the
    /// session's bytes come and go through [`Core::streams_turn`]; [`Core::feed`] takes nothing.
    pub fn session_begin_streams(&mut self) -> u64 {
        let s = self.session_begin();
        self.dx = Some(Demux::new());
        s
    }

    /// The transport's clock, in ms, said before a turn: a stream that takes none of its
    /// answers is given up by it ([`OUT_STALL_MS`]). A core that is never told the time gives
    /// no stream up.
    pub fn clock(&mut self, now_ms: u64) {
        self.now_ms = now_ms.max(1);
    }

    /// Is the session in force one with streams?
    pub fn has_streams(&self) -> bool {
        self.dx.is_some()
    }

    /// Streams the gateway has open here, frames waiting for their turn, and whether an
    /// invocation holds the others back (the console's status line, the tests).
    pub fn streams_state(&self) -> (usize, usize, bool) {
        self.dx.as_ref().map_or((0, 0, false), |d| (d.streams.len(), d.ready.len(), d.invoking.is_some()))
    }

    /// One turn of a session with streams: what the gateway did on `mux` since the last turn is
    /// taken in, whole frames go to the manager as far as their turn and its ring allow, and the
    /// manager's frames go to their streams as far as those take them. Call it after every frame
    /// given to `mux` (the order of the frames on the wire is the order of their turns) and
    /// whenever the manager signals. `true`: notify the manager.
    pub fn streams_turn(&mut self, mux: &mut Mux) -> bool {
        let Some(mut dx) = self.dx.take() else { return false };
        let mut notify = false;
        self.stalled(&mut dx, mux);
        for _ in 0..8 {
            dx.moved = false;
            while let Some(ev) = mux.event() {
                self.on_event(&mut dx, mux, ev);
            }
            // Streams that waited for something that has gone since: a turn, room, their upload's turn.
            let sids: Vec<u32> = dx.streams.keys().copied().collect();
            for sid in sids {
                self.pull(&mut dx, mux, sid);
            }
            self.advance(&mut dx, mux);
            if self.pump_in() {
                notify = true;
                dx.moved |= !dx.ready.is_empty();
            }
            notify |= self.pump_out_streams(&mut dx, mux);
            if !dx.moved {
                break;
            }
        }
        self.dx = Some(dx);
        notify
    }

    fn on_event(&mut self, dx: &mut Demux, mux: &mut Mux, ev: Event) {
        match ev {
            Event::Opened { id, service: sv, .. } => {
                if matches!(sv, service::CALL | service::CONFIG | service::BULK | service::INVOKE) {
                    self.stats.streams_opened += 1;
                    dx.streams.insert(id, St::new(sv));
                    if sv == service::BULK && dx.bulk_turn.is_none() {
                        dx.bulk_turn = Some(id);
                    }
                } else {
                    self.stats.streams_refused += 1;
                    mux.reset(id, mux::RESET_REFUSED);
                }
            }
            Event::Readable(id) => self.pull(dx, mux, id),
            Event::Left { id, .. } => {
                dx.report_gone(id);
                match dx.streams.get_mut(&id) {
                    // What it said is still read and handed on; no answer goes back. Once all
                    // of it has been read there is nothing to keep the stream for.
                    Some(st) if st.service != service::INVOKE => {
                        st.left = true;
                        if !st.ended {
                            self.pull(dx, mux, id);
                        } else if st.waiting.is_empty() {
                            self.close(dx, mux, id);
                        }
                    }
                    // An invocation nobody waits for is cancelled; so is the node's own stream.
                    _ => {
                        mux.reset(id, mux::RESET_CANCEL);
                        self.drop_stream(dx, id);
                    }
                }
            }
            Event::Reset { id, .. } => {
                dx.report_gone(id);
                match dx.streams.get_mut(&id) {
                    // The gateway had said all it had to and all of it was read: letting go of
                    // the stream after that takes nothing back (settings read ahead of their turn).
                    Some(st) if st.ended && !st.waiting.is_empty() && st.service != service::INVOKE => st.left = true,
                    _ => self.drop_stream(dx, id),
                }
            }
            Event::Writable(_) => {}
        }
    }

    /// The stream is over here; an invocation that was running for it is cancelled at the manager.
    fn drop_stream(&mut self, dx: &mut Demux, sid: u32) {
        if let Some(inv) = dx.forget(sid) {
            let mut h = MsgHdr::new(K_CANCEL, 0);
            h.inv = inv;
            self.queue(h, Vec::new());
        }
    }

    /// The exchange on the stream is over: our side is finished and the stream let go.
    fn close(&mut self, dx: &mut Demux, mux: &mut Mux, sid: u32) {
        let _ = mux.finish(sid);
        mux.release(sid);
        self.drop_stream(dx, sid);
    }

    /// Gather the stream's next frame from what the multiplexer holds for it, as far as it is
    /// there and the stream may be read now.
    fn pull(&mut self, dx: &mut Demux, mux: &mut Mux, sid: u32) {
        let invoke_max = self.asm.max_frame();
        loop {
            let Some(st) = dx.streams.get_mut(&sid) else { return };
            let settings = st.service == service::CONFIG;
            if (!settings && !st.waiting.is_empty()) || st.ended || st.refused || st.bad {
                return;
            }
            if st.service == service::BULK && dx.bulk_turn != Some(sid) {
                return;
            }
            if st.total == 0 {
                if st.head_len < 4 {
                    match mux.read(sid, &mut st.head[st.head_len..]) {
                        Ok(Read::Bytes(n)) => {
                            st.head_len += n;
                            dx.moved = true;
                            continue;
                        }
                        Ok(Read::Pending) => {
                            st.late = false;
                            return;
                        }
                        Ok(Read::End) if st.head_len == 0 => {
                            st.ended = true;
                            dx.moved = true;
                            // (Settings read ahead of their turn are still to be handed on.)
                            let over = st.left || settings || (st.answers > 0 && st.service != service::INVOKE);
                            if over && st.waiting.is_empty() {
                                self.close(dx, mux, sid);
                            }
                            return;
                        }
                        Ok(Read::End) => break, // it ends inside a frame
                        Err(_) => return self.drop_stream(dx, sid),
                    }
                }
                let max = match st.service {
                    service::INVOKE => invoke_max,
                    service::BULK => BULK_FRAME_MAX,
                    _ => SMALL_FRAME_MAX,
                };
                let total = match spark_proto::frame_len(st.head) {
                    Ok(t) if t <= max => t,
                    _ => break,
                };
                st.skim = st.service == service::INVOKE && total > INVOKE_FRAME_MAX;
                if settings {
                    if dx.settings > 0 && dx.settings + total > SETTINGS_MAX {
                        st.late = true;
                        return; // waits in its window, and keeps its place
                    }
                    dx.settings += total;
                    st.held += total;
                    self.stats.settings_peak = self.stats.settings_peak.max(dx.settings as u64);
                } else if !st.skim {
                    // The running invocation's frames are the only ones that can go on now:
                    // they never wait for room held by frames that wait for its end.
                    let running = dx.invoking.is_some_and(|(_, s)| s == Some(sid));
                    if !running && dx.gathered > 0 && dx.gathered + total > GATHER_MAX {
                        return; // waits in its window until others have gone
                    }
                    dx.gathered += total;
                    st.held += total;
                    self.stats.gathered_peak = self.stats.gathered_peak.max(dx.gathered as u64);
                }
                st.total = total;
                st.got = 4;
                st.buf = Vec::with_capacity(if st.skim { SKIM } else { total });
                st.buf.extend_from_slice(&st.head);
            }
            if st.got < st.total {
                let mut tmp = [0u8; 4096];
                let want = (st.total - st.got).min(tmp.len());
                match mux.read(sid, &mut tmp[..want]) {
                    Ok(Read::Bytes(n)) => {
                        let keep = if st.skim { n.min(SKIM - st.buf.len()) } else { n };
                        st.buf.extend_from_slice(&tmp[..keep]);
                        st.got += n;
                        dx.moved = true;
                    }
                    Ok(Read::Pending) => {
                        st.late = false;
                        return;
                    }
                    Ok(Read::End) => break,
                    Err(_) => return self.drop_stream(dx, sid),
                }
                if st.got < st.total {
                    continue;
                }
            }
            let buf = core::mem::take(&mut st.buf);
            let held = if st.skim { 0 } else { st.total };
            (st.head_len, st.total) = (0, 0);
            let (id, frame) = if st.skim {
                // All of it has been read past. A request: refused, as the manager's side would
                // have refused it whole. A host call's result: the cell hears `TooLarge`.
                let (first, tag) = (st.frames == 0, buf[spark_proto::HDR]);
                let mut id = [0u8; 8];
                id.copy_from_slice(&buf[6..spark_proto::HDR]);
                if buf[4..6] != spark_proto::PROTO_VERSION.to_le_bytes() {
                    break;
                }
                match (first, varint_u32(&buf[HEAD..])) {
                    (true, _) if tag == dx.invoke_tag => (u64::from_le_bytes(id), None),
                    (false, Some(call_id)) if tag == dx.result_tag => (u64::from_le_bytes(id), Some(Frame::HostCallResult { call_id, result: Err(spark_proto::ErrCode::TooLarge) })),
                    _ => break,
                }
            } else {
                match spark_proto::decode(&buf) {
                    Ok((id, frame, _)) => (id, Some(frame)),
                    Err(_) => break,
                }
            };
            drop(buf);
            // One exchange, one number: not 0 (the node's own), not another stream's, not that of
            // an invocation still running for a stream that is gone.
            let running = dx.invoking.is_some_and(|(i, s)| i == id && s != Some(sid));
            let ok = id != 0
                && !running
                && match st.id {
                    Some(mine) => mine == id,
                    None => !dx.ids.contains_key(&id),
                };
            if !ok {
                break;
            }
            if st.id.is_none() {
                st.id = Some(id);
                dx.ids.insert(id, sid);
            }
            let Some(frame) = frame else {
                // Nothing for the manager and nothing more from this stream: `Done` ends it.
                st.refused = true;
                st.frames += 1;
                self.stats.frames_in += 1;
                for (id, f) in invoke_too_large(id) {
                    self.direct.push_back(spark_proto::encode(id, &f));
                }
                return;
            };
            st.waiting.push_back((frame, held));
            // In the order of the wire: behind everything. What a stream of settings could not
            // gather when it came was there before whatever was completed since: behind the
            // stream's own last frame.
            let last = if st.late { dx.ready.iter().rposition(|s| *s == sid) } else { None };
            match last {
                Some(last) => dx.ready.insert(last + 1, sid),
                None => dx.ready.push_back(sid),
            }
            if !settings {
                return;
            }
        }
        // What was whole before it is still handed on (settings read ahead of their turn).
        match dx.streams.get_mut(&sid) {
            Some(st) if !st.waiting.is_empty() => st.bad = true,
            _ => self.fail(dx, mux, sid),
        }
    }

    /// What came on the stream is not an exchange: the stream ends, the session goes on.
    fn fail(&mut self, dx: &mut Demux, mux: &mut Mux, sid: u32) {
        self.stats.streams_failed += 1;
        mux.reset(sid, mux::RESET_ERROR);
        self.drop_stream(dx, sid);
    }

    /// Hand waiting frames on to the manager, in their order — while an invocation runs, only
    /// its own stream's.
    fn advance(&mut self, dx: &mut Demux, mux: &mut Mux) {
        while self.pending_bytes < PENDING_BYTES_MAX {
            let pos = match dx.invoking {
                Some((_, Some(its))) => dx.ready.iter().position(|s| *s == its),
                Some((_, None)) => None,
                None => {
                    // An upload's frame goes on only once all before it is in the manager's ring
                    // and half of that ring is free: chunks never take the room of a short
                    // exchange, which thus waits behind half a ring of them at most.
                    let mut room = None;
                    let mut pos = None;
                    for (i, sid) in dx.ready.iter().enumerate() {
                        if dx.streams.get(sid).is_some_and(|st| st.service == service::BULK) {
                            let ok = *room.get_or_insert_with(|| {
                                self.pending.is_empty()
                                    && self.to_mgr.free_or_wake(self.to_mgr.cap() / 2).unwrap_or_else(|_| {
                                        self.broken = true;
                                        false
                                    })
                            });
                            if !ok {
                                continue;
                            }
                        }
                        pos = Some(i);
                        break;
                    }
                    pos
                }
            };
            let Some(sid) = pos.and_then(|p| dx.ready.remove(p)) else { break };
            dx.moved = true;
            let Some(st) = dx.streams.get_mut(&sid) else { continue };
            let (Some((frame, held)), Some(id)) = (st.waiting.pop_front(), st.id) else { continue };
            st.held -= held;
            if st.service == service::CONFIG {
                dx.settings -= held;
            } else {
                dx.gathered -= held;
            }
            // An invocation's stream carries its `Invoke`, then only what answers its host calls;
            // no other stream carries any of those.
            let of_invocation = matches!(frame, Frame::Invoke { .. } | Frame::HostCallResult { .. } | Frame::Cancel);
            let ok = match (st.service == service::INVOKE, st.frames) {
                (true, 0) => matches!(frame, Frame::Invoke { .. }),
                (true, _) => matches!(frame, Frame::HostCallResult { .. } | Frame::Cancel),
                (false, _) => !of_invocation,
            };
            if !ok {
                self.fail(dx, mux, sid);
                continue;
            }
            st.frames += 1;
            st.answers = 0;
            self.stats.frames_in += 1;
            match frame_to_msgs_on(self.role, id, frame) {
                Xlate::Msgs(msgs) => {
                    for (mut h, p) in msgs {
                        if h.kind == K_INVOKE {
                            dx.invoking = Some((id, Some(sid)));
                        }
                        h.inv = id;
                        self.queue(h, p);
                    }
                }
                Xlate::Reply(frames) => {
                    for (_, f) in frames {
                        self.direct.push_back(spark_proto::encode(id, &f));
                    }
                }
                Xlate::Ignore => self.stats.frames_ignored += 1,
            }
            // The stream's next frame may have been waiting in its window.
            self.pull(dx, mux, sid);
            // The last of the settings read ahead of a stream that is over.
            match dx.streams.get(&sid) {
                Some(st) if !st.waiting.is_empty() => {}
                Some(st) if st.bad => self.fail(dx, mux, sid),
                Some(st) if st.ended && (st.left || st.service == service::CONFIG) => self.close(dx, mux, sid),
                _ => {}
            }
        }
    }

    /// A whole frame has left the manager's ring (or the broker's own queue), whatever becomes
    /// of it. The `Done` of the invocation the manager was running: the manager is free again,
    /// and the frames that waited behind that invocation go on.
    fn out_taken(&mut self, dx: &mut Demux, id: u64, done: bool) {
        dx.moved = true;
        if done && dx.invoking.map(|(i, _)| i) == Some(id) {
            dx.invoking = None;
        }
    }

    /// A whole frame has gone to its stream.
    fn out_sent(&mut self, dx: &mut Demux, mux: &mut Mux, sid: u32, done: bool) {
        dx.moved = true;
        self.stats.frames_out += 1;
        if let Some(st) = dx.streams.get_mut(&sid) {
            st.answers += 1;
            let invocation = st.service == service::INVOKE;
            if (done && invocation) || (st.ended && !invocation) {
                self.close(dx, mux, sid);
            }
        }
    }

    /// Keep the rest of a frame for its stream, behind what already waits for it.
    fn park(&mut self, dx: &mut Demux, sid: u32, rest: Vec<u8>, done: bool) {
        dx.parked += rest.len();
        self.stats.parked_peak = self.stats.parked_peak.max(dx.parked as u64);
        let p = dx.parks.entry(sid).or_insert_with(|| Park { q: VecDeque::new(), off: 0, since: self.now_ms });
        p.q.push_back((rest, done));
        dx.moved = true;
    }

    /// What waits for the streams, as far as each takes it now.
    fn unpark(&mut self, dx: &mut Demux, mux: &mut Mux) {
        if dx.parks.is_empty() {
            return;
        }
        let sids: Vec<u32> = dx.parks.keys().copied().collect();
        for sid in sids {
            loop {
                let Some(p) = dx.parks.get_mut(&sid) else { break };
                let Some((bytes, done)) = p.q.front() else {
                    dx.parks.remove(&sid);
                    break;
                };
                let (len, done) = (bytes.len(), *done);
                match mux.send(sid, &bytes[p.off..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        p.off += n;
                        p.since = self.now_ms;
                        dx.parked -= n;
                        dx.moved = true;
                        if p.off == len {
                            p.q.pop_front();
                            p.off = 0;
                            self.out_sent(dx, mux, sid, done);
                        }
                    }
                    // Its gateway reads no answer any more (it let the stream go): what waited
                    // for it goes nowhere. What it said is still handed on.
                    Err(_) => {
                        self.stats.frames_unrouted += dx.unwait(sid);
                        break;
                    }
                }
            }
        }
    }

    /// Streams that have taken nothing of what waits for them for [`OUT_STALL_MS`] are given up.
    fn stalled(&mut self, dx: &mut Demux, mux: &mut Mux) {
        let now = self.now_ms;
        if now == 0 {
            return;
        }
        let late = |since: u64| since != 0 && now.saturating_sub(since) >= OUT_STALL_MS;
        let mut gone: Vec<u32> = dx.parks.iter().filter(|(_, p)| late(p.since)).map(|(sid, _)| *sid).collect();
        if let Some((sid, since)) = dx.blocked {
            if late(since) && !gone.contains(&sid) {
                gone.push(sid);
            }
        }
        for sid in gone {
            self.give_up(dx, mux, sid);
        }
    }

    /// The gateway takes none of this stream's answers: the stream is over, and so is the
    /// invocation that was running for it.
    fn give_up(&mut self, dx: &mut Demux, mux: &mut Mux, sid: u32) {
        self.stats.streams_stalled += 1;
        mux.reset(sid, mux::RESET_CANCEL);
        dx.report_gone(sid);
        self.stats.frames_unrouted += dx.unwait(sid);
        self.drop_stream(dx, sid);
        dx.moved = true;
    }

    /// One of the broker's own answers, whole: to its stream as far as that takes it, the rest
    /// kept for it.
    fn out_own(&mut self, dx: &mut Demux, mux: &mut Mux, frame: Vec<u8>) {
        let (sid, id, done) = match dx.route(mux, &frame) {
            Out::To { sid, id, done } => (sid, id, done),
            Out::Drop { id, done } => {
                self.out_taken(dx, id, done);
                self.stats.frames_unrouted += 1;
                return;
            }
            Out::Idle => return,
        };
        self.out_taken(dx, id, done);
        let n = match mux.send(sid, if dx.parks.contains_key(&sid) { &[] } else { &frame }) {
            Ok(n) => n,
            Err(_) => {
                self.stats.frames_unrouted += 1;
                return;
            }
        };
        if n == frame.len() {
            self.out_sent(dx, mux, sid, done);
        } else if dx.parked + frame.len() - n <= PARK_MAX {
            self.park(dx, sid, frame[n..].to_vec(), done);
        } else {
            // Its gateway reads none of this stream's answers, and there is no room to keep
            // more of them: the stream is given up now.
            self.stats.frames_unrouted += 1;
            self.give_up(dx, mux, sid);
        }
    }

    /// [`Core::pump_out`] of a session with streams: every frame to the stream of its id.
    fn pump_out_streams(&mut self, dx: &mut Demux, mux: &mut Mux) -> bool {
        let mut notify = false;
        loop {
            if self.broken {
                break;
            }
            self.unpark(dx, mux);
            // The broker's own answers go between the manager's frames, never inside one.
            if self.out_off == 0 && self.acked {
                while let Some(frame) = self.direct.pop_front() {
                    self.out_own(dx, mux, frame);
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
                    }
                }
                K_FRAME if self.acked => {
                    let len = h.len as usize;
                    let mut buf = [0u8; 4096];
                    if self.out_off == 0 {
                        let k = len.min(HEAD);
                        dx.out = if self.from_mgr.payload(&h, 0, &mut buf[..k]) { dx.route(mux, &buf[..k]) } else { Out::Drop { id: 0, done: false } };
                    }
                    let mut parked = false;
                    while self.out_off < len {
                        // A stream that is gone takes nothing ever again: the rest goes nowhere.
                        let Out::To { sid, id, done } = dx.out else { break };
                        // Behind what already waits for this stream; else what the stream takes.
                        let room = match mux.send(sid, &[]) {
                            Ok(_) if dx.parks.contains_key(&sid) => 0,
                            Ok(_) => mux.send_room(sid),
                            Err(_) => {
                                dx.out = Out::Drop { id, done };
                                continue;
                            }
                        };
                        let n = room.min(len - self.out_off).min(buf.len());
                        if n > 0 {
                            if !self.from_mgr.payload(&h, self.out_off, &mut buf[..n]) {
                                break;
                            }
                            let _ = mux.send(sid, &buf[..n]);
                            self.out_off += n;
                            dx.blocked = None;
                            dx.moved = true;
                            continue;
                        }
                        // The stream takes no more now: the rest steps aside for the frames
                        // behind it in the ring, if there is room to keep it.
                        let rest = len - self.out_off;
                        if dx.parked + rest <= PARK_MAX {
                            let mut bytes = alloc::vec![0u8; rest];
                            if self.from_mgr.payload(&h, self.out_off, &mut bytes) {
                                self.park(dx, sid, bytes, done);
                                parked = true;
                            }
                            break;
                        }
                        if dx.blocked.map(|(s, _)| s) != Some(sid) {
                            dx.blocked = Some((sid, self.now_ms));
                        }
                        if self.out_off == 0 {
                            dx.out = Out::Idle;
                        }
                        return notify;
                    }
                    dx.blocked = None;
                    match core::mem::replace(&mut dx.out, Out::Idle) {
                        Out::To { sid, id, done } => {
                            self.out_taken(dx, id, done);
                            if !parked {
                                self.out_sent(dx, mux, sid, done);
                            }
                        }
                        Out::Drop { id, done } => {
                            self.out_taken(dx, id, done);
                            self.stats.frames_unrouted += 1;
                        }
                        Out::Idle => {}
                    }
                }
                K_FRAME => self.stats.frames_stale += 1,
                _ => {}
            }
            self.out_off = 0;
            dx.moved = true;
            notify |= self.from_mgr.consume(&h);
        }
        notify
    }
}

/// A `u32` as postcard writes it, from the start of `b`.
fn varint_u32(b: &[u8]) -> Option<u32> {
    let mut v = 0u64;
    for (i, byte) in b.iter().take(5).enumerate() {
        v |= ((byte & 0x7f) as u64) << (7 * i);
        if byte & 0x80 == 0 {
            return u32::try_from(v).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests;
