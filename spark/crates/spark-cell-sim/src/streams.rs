// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A session with streams, as the model of a node takes it (docs/CONTROL_CHANNEL.md §5.6).
//!
//! On a node the broker stands between the gateway's streams and the one manager
//! (`spark-bmsg`, `bridge/streams.rs`). The model has no broker: its one loop reads frames from a
//! byte stream and writes frames to it. This is that byte stream for a session with streams —
//! the broker's rules, for a manager that is a loop in the same thread:
//!
//! * **In.** Each stream gathers its own frames; a whole frame is handed to the loop when its turn
//!   comes, in the order the frames were completed on the wire. Every frame of a stream carries
//!   the same non-zero number, the exchange's.
//! * **Settings.** The stream of settings is read ahead of its turn: every whole frame of it takes
//!   its place in the order at once (up to [`SETTINGS_MAX`] waiting; beyond that the rest stands
//!   in its window and then goes right behind the stream's last waiting frame). What the gateway
//!   said there before it started an exchange is handed on before that exchange.
//! * **Out.** The loop writes the number of the request into its answer; the answer goes to the
//!   stream that number came on. A frame numbered 0 (`Hello`) goes to the stream the model opens
//!   itself (`REPORT`). An answer whose stream is gone is dropped.
//! * **One invocation at a time.** From an `Invoke` until its `Done` only frames of that
//!   invocation's stream are handed on; the others wait.
//! * **Ends.** The model finishes its side of a stream after `Done` on an invocation's stream,
//!   after an answer once the gateway has finished its side on any other, at the gateway's end on
//!   a stream of settings. A stream the gateway resets takes its invocation with it: the loop
//!   reads a `Cancel` in place of the host call's result.
//! * What is not an exchange — number 0, another number than the stream's first, a number in use,
//!   a frame the stream's service does not carry, one that does not decode or is too large — ends
//!   its stream (`RESET_ERROR`), not the session.
//!
//! Where the model is not the node. The node's manager takes an upload's chunks between other
//! exchanges; the model reads an artifact in one go (`recv_artifact`), so here an upload holds
//! the other streams back from its `Artifact` to its `ArtifactStored`, as an invocation does. And
//! the model reads the socket only while its loop reads or writes: a cell that computes without a
//! host call for longer than the gateway's patience (10 s) loses the session, as it always did
//! on the model's link without streams; a node's broker answers pings whatever its manager does.

use super::LinkSrv;
use spark_link::mux::{self, Event, Mux, Read as Got, Role, service};
use spark_proto::Frame;
use std::collections::{BTreeMap, VecDeque};
use std::io;

/// The largest frame on a stream of settings or of a short exchange (the broker's bound).
const SMALL_FRAME_MAX: usize = 4 + (1 << 20);
/// The largest frame of an upload: one chunk (the broker's bound).
const BULK_FRAME_MAX: usize = 4 + (1 << 20) + 4096;

/// Bytes of settings held at once, gathered or waiting for their turn (the broker's bound).
const SETTINGS_MAX: usize = 2 * SMALL_FRAME_MAX;

/// What a frame of the gateway is, as far as its turn and its stream care.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Invoke,
    /// What only an invocation's stream carries after its `Invoke`.
    OfInvocation,
    /// The start of an upload's bytes.
    Artifact,
    Other,
}

struct St {
    service: u8,
    /// The exchange's number: the id of the stream's first frame.
    id: Option<u64>,
    /// The frame being gathered, from its 4 bytes of length on.
    buf: Vec<u8>,
    /// Its whole length; 0: not known yet.
    total: usize,
    /// Whole frames waiting for their turn. One at most, but on a stream of settings.
    waiting: VecDeque<(Vec<u8>, Kind)>,
    /// Bytes of a stream of settings counted in the bound: its frame being gathered and those waiting.
    held: usize,
    /// A stream of settings whose window holds what the bound did not let it gather: what it
    /// gathers until it has caught up goes behind the stream's last waiting frame.
    late: bool,
    /// What came after the frames that wait is not an exchange: the stream ends once they have
    /// been handed on.
    bad: bool,
    /// Frames of this stream handed on so far.
    frames: u64,
    /// Answers sent since the stream's last frame was handed on.
    answers: u32,
    /// The gateway finished its side and all of it was read.
    ended: bool,
    /// The gateway let the stream go: it reads no answer.
    left: bool,
    /// An upload answered for good (`ArtifactStored`): what else comes on the stream is dropped,
    /// as the node's manager drops the chunks of an upload it refused.
    over: bool,
}

/// The exchange the model's loop is inside of: nothing but its stream's frames is handed on.
struct Hold {
    id: u64,
    /// Its stream, while that is still there.
    sid: Option<u32>,
    /// An upload (over at any answer) or an invocation (over at its `Done`).
    upload: bool,
    /// The loop has been told that the stream is gone.
    told: bool,
}

/// What the model counts of a session with streams (its tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub opened: u64,
    pub refused: u64,
    /// Streams ended for what came on them (`RESET_ERROR`).
    pub failed: u64,
    pub frames_in: u64,
    pub frames_out: u64,
    /// Answers whose stream was gone.
    pub unrouted: u64,
    /// Invocations and uploads whose stream went while they ran.
    pub cancelled: u64,
}

pub(crate) struct MuxSrv {
    pub(crate) link: LinkSrv,
    mux: Mux,
    streams: BTreeMap<u32, St>,
    /// Which stream an exchange's answers go to.
    ids: BTreeMap<u64, u32>,
    /// Streams with a whole frame waiting, in the order the frames were completed.
    ready: VecDeque<u32>,
    /// Bytes of settings held (see [`SETTINGS_MAX`]).
    settings: usize,
    hold: Option<Hold>,
    /// The upload stream being read: one at a time.
    bulk_turn: Option<u32>,
    /// The stream the model opened for its own frames.
    report: Option<u32>,
    /// The frame the loop is reading.
    cur: Vec<u8>,
    cur_off: usize,
    /// The frame the loop is writing.
    out: Vec<u8>,
    frame: Vec<u8>,
    counts: std::sync::Arc<std::sync::Mutex<Counts>>,
}

fn broke(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("link: the gateway broke the rules of the streams: {what}"))
}

impl MuxSrv {
    pub(crate) fn new(link: LinkSrv, counts: std::sync::Arc<std::sync::Mutex<Counts>>) -> MuxSrv {
        MuxSrv {
            link,
            mux: Mux::new(Role::Responder, mux::Config::default()),
            streams: BTreeMap::new(),
            ids: BTreeMap::new(),
            ready: VecDeque::new(),
            settings: 0,
            hold: None,
            bulk_turn: None,
            report: None,
            cur: Vec::new(),
            cur_off: 0,
            out: Vec::new(),
            frame: Vec::new(),
            counts,
        }
    }

    fn count(&self, f: impl FnOnce(&mut Counts)) {
        f(&mut self.counts.lock().unwrap());
    }

    /// What a record of the session means; false at the end of the session.
    pub(crate) fn on_record(&mut self, kind: u8, data: &[u8]) -> io::Result<bool> {
        match kind {
            spark_link::REC_MUX => {
                self.mux.on_frame(data).map_err(|v| broke(v.0))?;
                if let Some(v) = self.mux.violation() {
                    return Err(broke(v.0));
                }
            }
            spark_link::REC_PING => self.link.send(spark_link::REC_PONG, data)?,
            spark_link::REC_CLOSE => return Ok(false),
            spark_link::REC_DATA => return Err(broke("a data record in a session with streams")),
            _ => {} // a pong, or a kind from a newer gateway
        }
        Ok(true)
    }

    /// One record from the socket, taken; false at the end of the session.
    fn step(&mut self) -> io::Result<bool> {
        let more = match self.link.pull()? {
            Some((kind, data)) => self.on_record(kind, &data)?,
            None => false,
        };
        self.events();
        Ok(more)
    }

    /// Everything the multiplexer has to send, to the socket. Returns whether there was anything.
    fn flush(&mut self) -> io::Result<bool> {
        let mut any = false;
        loop {
            self.frame.clear();
            if !self.mux.next_frame(&mut self.frame, spark_link::MAX_DATA) {
                return Ok(any);
            }
            self.link.send(spark_link::REC_MUX, &self.frame)?;
            any = true;
        }
    }

    fn events(&mut self) {
        while let Some(ev) = self.mux.event() {
            match ev {
                Event::Opened { id, service: sv, .. } => {
                    if matches!(sv, service::CALL | service::CONFIG | service::BULK | service::INVOKE) {
                        self.count(|c| c.opened += 1);
                        self.streams.insert(id, St { service: sv, id: None, buf: Vec::new(), total: 0, waiting: VecDeque::new(), held: 0, late: false, bad: false, frames: 0, answers: 0, ended: false, left: false, over: false });
                        if sv == service::BULK && self.bulk_turn.is_none() {
                            self.bulk_turn = Some(id);
                        }
                    } else {
                        self.count(|c| c.refused += 1);
                        self.mux.reset(id, mux::RESET_REFUSED);
                    }
                }
                Event::Readable(id) => self.pull(id),
                Event::Left { id, .. } => {
                    if self.report == Some(id) {
                        self.report = None;
                    }
                    match self.streams.get_mut(&id) {
                        // What it said is still read and handed on; no answer goes back.
                        Some(st) if st.service != service::INVOKE => {
                            st.left = true;
                            if !st.ended {
                                self.pull(id);
                            } else if st.waiting.is_empty() {
                                self.close(id);
                            }
                        }
                        // An invocation nobody waits for is cancelled; so is the model's own stream.
                        _ => {
                            self.mux.reset(id, mux::RESET_CANCEL);
                            self.drop_stream(id);
                        }
                    }
                }
                Event::Reset { id, .. } => {
                    if self.report == Some(id) {
                        self.report = None;
                    }
                    match self.streams.get_mut(&id) {
                        // The gateway had said all it had to and all of it was read: letting go
                        // of the stream after that takes nothing back (settings read ahead).
                        Some(st) if st.ended && !st.waiting.is_empty() && st.service != service::INVOKE => st.left = true,
                        _ => self.drop_stream(id),
                    }
                }
                Event::Writable(_) => {}
            }
        }
    }

    /// The stream is over here. An invocation or an upload that was running for it is to be
    /// given up: the loop is told at its next read.
    fn drop_stream(&mut self, sid: u32) {
        let Some(st) = self.streams.remove(&sid) else { return };
        self.settings -= st.held;
        if let Some(id) = st.id {
            self.ids.remove(&id);
        }
        self.ready.retain(|s| *s != sid);
        if self.bulk_turn == Some(sid) {
            self.bulk_turn = self.streams.iter().find(|(_, s)| s.service == service::BULK).map(|(k, _)| *k);
        }
        if let Some(h) = self.hold.as_mut().filter(|h| h.sid == Some(sid)) {
            h.sid = None;
            self.count(|c| c.cancelled += 1);
        }
    }

    /// The exchange on the stream is over: our side is finished and the stream let go.
    fn close(&mut self, sid: u32) {
        let _ = self.mux.finish(sid);
        self.mux.release(sid);
        self.drop_stream(sid);
    }

    /// What came on the stream is not an exchange: the stream ends, the session goes on.
    fn fail(&mut self, sid: u32) {
        self.count(|c| c.failed += 1);
        self.mux.reset(sid, mux::RESET_ERROR);
        self.drop_stream(sid);
    }

    /// Gather the stream's next frame from what the multiplexer holds for it, as far as it is
    /// there and the stream may be read now.
    fn pull(&mut self, sid: u32) {
        loop {
            let Some(st) = self.streams.get_mut(&sid) else { return };
            let settings = st.service == service::CONFIG;
            if (!settings && !st.waiting.is_empty()) || st.ended || st.bad {
                return;
            }
            if st.service == service::BULK && self.bulk_turn != Some(sid) {
                return;
            }
            if st.total == 0 {
                if st.buf.len() < 4 {
                    let have = st.buf.len();
                    let mut head = [0u8; 4];
                    match self.mux.read(sid, &mut head[..4 - have]) {
                        Ok(Got::Bytes(n)) => {
                            st.buf.extend_from_slice(&head[..n]);
                            continue;
                        }
                        Ok(Got::Pending) => {
                            st.late = false;
                            return;
                        }
                        Ok(Got::End) if have == 0 => {
                            st.ended = true;
                            // (Settings read ahead of their turn are still to be handed on.)
                            if (st.left || settings || (st.answers > 0 && st.service != service::INVOKE)) && st.waiting.is_empty() {
                                self.close(sid);
                            }
                            return;
                        }
                        Ok(Got::End) => break, // it ends inside a frame
                        Err(_) => return self.drop_stream(sid),
                    }
                }
                let max = match st.service {
                    service::INVOKE => 4 + spark_proto::MAX_FRAME,
                    service::BULK => BULK_FRAME_MAX,
                    _ => SMALL_FRAME_MAX,
                };
                let total = match spark_proto::frame_len([st.buf[0], st.buf[1], st.buf[2], st.buf[3]]) {
                    Ok(t) if t <= max => t,
                    _ => break,
                };
                if settings {
                    if self.settings > 0 && self.settings + total > SETTINGS_MAX {
                        st.late = true;
                        return; // waits in its window, and keeps its place
                    }
                    self.settings += total;
                    st.held += total;
                }
                st.total = total;
            }
            if st.buf.len() < st.total {
                let mut tmp = [0u8; 16384];
                let want = (st.total - st.buf.len()).min(tmp.len());
                match self.mux.read(sid, &mut tmp[..want]) {
                    Ok(Got::Bytes(n)) => st.buf.extend_from_slice(&tmp[..n]),
                    Ok(Got::Pending) => {
                        st.late = false;
                        return;
                    }
                    Ok(Got::End) => break,
                    Err(_) => return self.drop_stream(sid),
                }
                if st.buf.len() < st.total {
                    continue;
                }
            }
            let buf = std::mem::take(&mut st.buf);
            st.total = 0;
            let Ok((id, frame, _)) = spark_proto::decode(&buf) else { break };
            // One exchange, one number: not 0 (the model's own), not another stream's, not that
            // of an invocation still running for a stream that is gone.
            let running = self.hold.as_ref().is_some_and(|h| h.id == id && h.sid != Some(sid));
            let ok = id != 0
                && !running
                && match st.id {
                    Some(mine) => mine == id,
                    None => !self.ids.contains_key(&id),
                };
            if !ok {
                break;
            }
            if st.over {
                continue;
            }
            if st.id.is_none() {
                st.id = Some(id);
                self.ids.insert(id, sid);
            }
            let kind = match frame {
                Frame::Invoke { .. } => Kind::Invoke,
                Frame::HostCallResult { .. } | Frame::Cancel => Kind::OfInvocation,
                Frame::Artifact { .. } => Kind::Artifact,
                _ => Kind::Other,
            };
            st.waiting.push_back((buf, kind));
            // In the order of the wire: behind everything. What a stream of settings could not
            // gather when it came was there before whatever was completed since: behind the
            // stream's own last frame.
            let last = if st.late { self.ready.iter().rposition(|s| *s == sid) } else { None };
            match last {
                Some(last) => self.ready.insert(last + 1, sid),
                None => self.ready.push_back(sid),
            }
            if !settings {
                return;
            }
        }
        // What was whole before it is still handed on (settings read ahead of their turn).
        match self.streams.get_mut(&sid) {
            Some(st) if !st.waiting.is_empty() => st.bad = true,
            _ => self.fail(sid),
        }
    }

    /// The next frame for the model's loop, if one may be handed on now.
    fn next(&mut self) -> Option<Vec<u8>> {
        self.events();
        // Streams that waited for something that has gone since: their upload's turn.
        let sids: Vec<u32> = self.streams.keys().copied().collect();
        for sid in sids {
            self.pull(sid);
        }
        loop {
            let pos = match self.hold.as_mut() {
                Some(Hold { sid: Some(its), .. }) => self.ready.iter().position(|s| s == its),
                // Its gateway stopped waiting: said once, in place of what the loop waits for.
                Some(h) => {
                    if h.told {
                        return None;
                    }
                    h.told = true;
                    return Some(spark_proto::encode(h.id, &Frame::Cancel));
                }
                None => (!self.ready.is_empty()).then_some(0),
            };
            let sid = self.ready.remove(pos?)?;
            let Some(st) = self.streams.get_mut(&sid) else { continue };
            let (Some((bytes, kind)), Some(id)) = (st.waiting.pop_front(), st.id) else { continue };
            if st.service == service::CONFIG {
                st.held -= bytes.len();
                self.settings -= bytes.len();
            }
            // An invocation's stream carries its `Invoke`, then only what answers its host calls;
            // no other stream carries any of those.
            let ok = match (st.service == service::INVOKE, st.frames) {
                (true, 0) => kind == Kind::Invoke,
                (true, _) => kind == Kind::OfInvocation,
                (false, _) => !matches!(kind, Kind::Invoke | Kind::OfInvocation),
            };
            if !ok {
                self.fail(sid);
                continue;
            }
            st.frames += 1;
            st.answers = 0;
            match kind {
                Kind::Invoke => self.hold = Some(Hold { id, sid: Some(sid), upload: false, told: false }),
                Kind::Artifact => self.hold = Some(Hold { id, sid: Some(sid), upload: true, told: false }),
                _ => {}
            }
            self.count(|c| c.frames_in += 1);
            // The stream's next frame may have been waiting in its window.
            self.pull(sid);
            // The last of the settings read ahead of a stream that is over.
            match self.streams.get(&sid) {
                Some(st) if !st.waiting.is_empty() => {}
                Some(st) if st.bad => self.fail(sid),
                Some(st) if st.ended && (st.left || st.service == service::CONFIG) => self.close(sid),
                _ => {}
            }
            return Some(bytes);
        }
    }

    /// A whole frame of the model's loop, to the stream of its number.
    fn forward(&mut self, frame: &[u8]) -> io::Result<()> {
        let (id, done, stored) = match spark_proto::decode(frame) {
            Ok((id, f, _)) => (id, matches!(f, Frame::Done { .. }), matches!(f, Frame::ArtifactStored { .. })),
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the model wrote what is not a frame: {e:?}"))),
        };
        let to = match self.ids.get(&id) {
            Some(&sid) => Some(sid),
            // The model's own word: on the stream the model opens.
            None if id == 0 => {
                if self.report.is_none() {
                    self.report = self.mux.open(service::REPORT, false).ok();
                }
                self.report
            }
            None => None,
        };
        let mut sent = to.is_some();
        if let Some(sid) = to {
            let mut off = 0;
            while off < frame.len() {
                match self.mux.send(sid, &frame[off..]) {
                    Ok(n) => {
                        off += n;
                        // The stream's buffer is full and nothing of it can go: the gateway has
                        // to read and say so (or to give the stream up) before the rest goes.
                        if !self.flush()? && n == 0 && !self.step()? {
                            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the gateway closed the link"));
                        }
                    }
                    // The stream is gone: the rest goes nowhere.
                    Err(_) => {
                        sent = false;
                        break;
                    }
                }
            }
        }
        self.count(|c| if sent { c.frames_out += 1 } else { c.unrouted += 1 });
        // The loop is free again: the frames that waited behind the exchange go on.
        if self.hold.as_ref().is_some_and(|h| h.id == id && (done || h.upload)) {
            self.hold = None;
        }
        if let Some((sid, st)) = to.and_then(|sid| Some((sid, self.streams.get_mut(&sid)?))) {
            st.answers += 1;
            let invocation = st.service == service::INVOKE;
            if (done && invocation) || (st.ended && !invocation) {
                self.close(sid);
            } else if stored {
                // The upload is answered for good. What the gateway had already sent after it —
                // the chunks of an upload that was refused — is read and dropped, the frame that
                // was waiting for its turn too; the stream ends at the gateway's end.
                st.over = true;
                if !st.waiting.is_empty() {
                    st.waiting.clear();
                    self.ready.retain(|s| *s != sid);
                }
                self.pull(sid);
            }
        }
        self.flush().map(|_| ())
    }
}

impl io::Read for MuxSrv {
    /// The bytes of the frames whose turn it is, one frame after the other; `Ok(0)`: the session
    /// is over.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.cur_off < self.cur.len() {
                let n = buf.len().min(self.cur.len() - self.cur_off);
                buf[..n].copy_from_slice(&self.cur[self.cur_off..self.cur_off + n]);
                self.cur_off += n;
                return Ok(n);
            }
            let next = self.next();
            // Reading gives the gateway room again; a refused stream is told.
            self.flush()?;
            match next {
                Some(frame) => {
                    self.cur = frame;
                    self.cur_off = 0;
                }
                None => {
                    if !self.step()? {
                        return Ok(0);
                    }
                }
            }
        }
    }
}

impl io::Write for MuxSrv {
    /// Frames, whole or in pieces; each goes to its stream when its last byte is here.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out.extend_from_slice(buf);
        while self.out.len() >= 4 {
            let total = spark_proto::frame_len([self.out[0], self.out[1], self.out[2], self.out[3]]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("the model wrote what is not a frame: {e:?}")))?;
            if self.out.len() < total {
                break;
            }
            let frame: Vec<u8> = self.out.drain(..total).collect();
            self.forward(&frame)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.link.stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LinkCfg;
    use spark_link::chan::{self, Chan, Connected, Stream};
    use spark_link::dial::Dial;
    use spark_link::kk::{self, StaticKey};
    use spark_proto::io::{read_frame, write_frame};
    use spark_proto::{ArtifactKind, HostCall, HostReply, InvokeLimits, Outcome};
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const WAIT: Option<Duration> = Some(Duration::from_secs(5));

    /// A gateway's session with streams to a loop the test writes itself: `manager` gets the
    /// byte stream the model's loop gets, in a thread; its end is waited for with the handle.
    fn session(manager: impl FnOnce(&mut MuxSrv) + Send + 'static) -> (Chan, std::thread::JoinHandle<()>, Arc<Mutex<Counts>>) {
        let (node, gw) = ([7u8; 32], [9u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let cfg = LinkCfg::with_keys(None, node, vec![public(gw)]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let counts: Arc<Mutex<Counts>> = Arc::default();
        let c2 = counts.clone();
        let node = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut link = LinkSrv::accept(tcp, &cfg).unwrap();
            let (kind, data) = link.first().unwrap();
            assert!(link.streams);
            let mut srv = MuxSrv::new(link, c2);
            assert!(srv.on_record(kind, &data).unwrap());
            manager(&mut srv);
        });
        let dial = Dial::keys(StaticKey::from_secret(gw), vec![public([7u8; 32])], None);
        let open = move || {
            let s = TcpStream::connect(addr)?;
            s.set_read_timeout(WAIT)?;
            Ok(s)
        };
        let cfg = chan::Config { accept: true, ..chan::Config::initiator() };
        let Connected::Streams { chan, .. } = chan::connect(&dial, open, kk::LINE_CONTROL, cfg).unwrap() else { panic!("no streams") };
        (chan, node, counts)
    }

    fn open(chan: &Chan, sv: u8) -> Stream {
        let mut s = chan.open(sv, sv == service::BULK, WAIT).unwrap();
        s.set_read_timeout(WAIT);
        s
    }

    fn ended(s: &mut Stream) -> bool {
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).map(|n| n == 0).unwrap_or(false)
    }

    fn invoke() -> Frame {
        Frame::Invoke { deploy: 1, limits: InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 }, seed: [0; 32], realtime_ns: 0, env: vec![], head: vec![], body: vec![] }
    }

    fn done() -> Frame {
        Frame::Done { outcome: Outcome::Ok, usage: Default::default() }
    }

    /// What the model's loop relies on (it reads the result of a host call, or an artifact's
    /// chunks, straight after asking — anything else there is an error to it): from an `Invoke`
    /// to its `Done`, and from an `Artifact` to its `ArtifactStored`, the loop is handed only the
    /// frames of that exchange's stream, whatever else has arrived; the others get their turn
    /// after it, each answered on its own stream.
    #[test]
    fn inside_an_invocation_or_an_upload_the_loop_reads_only_that_exchanges_frames() {
        let call = HostCall::Sleep { us: 1 };
        let result = Frame::HostCallResult { call_id: 0, result: Ok(HostReply::Unit) };
        let hash = [3u8; 32];
        let chunk = move |offset: u64| Frame::ArtifactChunk { hash, offset, data: vec![offset as u8; 100_000] };
        // The answer of a call larger than a stream's window: the loop's write waits for the
        // gateway to read, and goes through whole.
        let body: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();

        let (r2, c2, b2) = (result.clone(), call.clone(), body.clone());
        let (chan, node, counts) = session(move |m| {
            let next = |m: &mut MuxSrv| read_frame(m).unwrap();
            // An invocation with a host call; a short exchange arrives meanwhile and waits.
            assert_eq!(next(m), (1, invoke()));
            write_frame(m, 1, &Frame::HostCall { call_id: 0, call: c2.clone() }).unwrap();
            assert_eq!(next(m), (1, r2.clone()));
            write_frame(m, 1, &Frame::Response { head: b"{}".to_vec(), body: b2 }).unwrap();
            write_frame(m, 1, &done()).unwrap();
            assert_eq!(next(m), (2, Frame::Stats));
            write_frame(m, 2, &Frame::StatsReply { items: vec![] }).unwrap();
            // An upload: its chunks one after the other, the short exchange after its answer.
            assert!(matches!(next(m), (5, Frame::Artifact { .. })));
            assert_eq!(next(m), (5, chunk(0)));
            assert_eq!(next(m), (5, chunk(100_000)));
            write_frame(m, 5, &Frame::ArtifactStored { hash, error: None }).unwrap();
            assert_eq!(next(m), (6, Frame::Stats));
            write_frame(m, 6, &Frame::StatsReply { items: vec![] }).unwrap();
            // An invocation whose gateway stops waiting in the middle of a host call: the loop
            // reads a `Cancel` where it waited for the result; its `Done` goes nowhere, and the
            // exchange that waited behind it goes on.
            assert_eq!(next(m), (7, invoke()));
            write_frame(m, 7, &Frame::HostCall { call_id: 0, call: c2 }).unwrap();
            assert_eq!(next(m), (7, Frame::Cancel));
            write_frame(m, 7, &done()).unwrap();
            assert_eq!(next(m), (8, Frame::Stats));
            write_frame(m, 8, &Frame::StatsReply { items: vec![] }).unwrap();
            // The session's end.
            assert_eq!(read_frame(m).unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
        });

        let stats = |id: u64| {
            let mut s = open(&chan, service::CALL);
            write_frame(&mut s, id, &Frame::Stats).unwrap();
            s.finish().unwrap();
            s
        };
        let answered = |mut s: Stream, id: u64| {
            assert!(matches!(read_frame(&mut s).unwrap(), (got, Frame::StatsReply { .. }) if got == id));
            assert!(ended(&mut s));
        };

        let mut inv = open(&chan, service::INVOKE);
        write_frame(&mut inv, 1, &invoke()).unwrap();
        assert_eq!(read_frame(&mut inv).unwrap(), (1, Frame::HostCall { call_id: 0, call: call.clone() }));
        let waiting = stats(2); // on the wire before the host call's result
        write_frame(&mut inv, 1, &result).unwrap();
        assert_eq!(read_frame(&mut inv).unwrap(), (1, Frame::Response { head: b"{}".to_vec(), body }));
        assert_eq!(read_frame(&mut inv).unwrap(), (1, done()));
        assert!(ended(&mut inv));
        answered(waiting, 2);

        let mut up = open(&chan, service::BULK);
        write_frame(&mut up, 5, &Frame::Artifact { hash, len: 200_000, kind: ArtifactKind::Module, sig: vec![] }).unwrap();
        write_frame(&mut up, 5, &chunk(0)).unwrap();
        let waiting = stats(6); // between the chunks
        write_frame(&mut up, 5, &chunk(100_000)).unwrap();
        up.finish().unwrap();
        assert_eq!(read_frame(&mut up).unwrap(), (5, Frame::ArtifactStored { hash, error: None }));
        assert!(ended(&mut up));
        answered(waiting, 6);

        let mut inv = open(&chan, service::INVOKE);
        write_frame(&mut inv, 7, &invoke()).unwrap();
        assert_eq!(read_frame(&mut inv).unwrap(), (7, Frame::HostCall { call_id: 0, call }));
        let waiting = stats(8);
        inv.reset(mux::RESET_CANCEL);
        answered(waiting, 8);

        let seen = *counts.lock().unwrap();
        // In: 2 + 1, 3 + 1, 1 + 1 (the `Cancel` is the model's own word to its loop). Out: 3 + 1, 1 + 1, 1 + 1,
        // and the `Done` nobody waited for.
        assert_eq!(seen, Counts { opened: 6, refused: 0, failed: 0, frames_in: 9, frames_out: 8, unrouted: 1, cancelled: 1 });
        chan.close(0);
        node.join().unwrap();
    }

    /// The stream of settings is read ahead of its turn (the broker's rule): what the gateway
    /// said there before it started an exchange is handed to the loop before that exchange,
    /// however long the loop was busy meanwhile — and what it said after, after. The end of
    /// the stream takes nothing of it back.
    #[test]
    fn settings_said_before_an_exchange_reach_the_loop_before_it() {
        use std::io::Write;
        let call = HostCall::Sleep { us: 1 };
        let result = Frame::HostCallResult { call_id: 0, result: Ok(HostReply::Unit) };
        let grant = |t: u64| Frame::EdgeGrant { tenant: t, rps: 1, calls: 1, now_ns: 1 };
        let (r2, c2) = (result.clone(), call.clone());
        let (chan, node, counts) = session(move |m| {
            let next = |m: &mut MuxSrv| read_frame(m).unwrap();
            assert_eq!(next(m), (1, invoke()));
            write_frame(m, 1, &Frame::HostCall { call_id: 0, call: c2 }).unwrap();
            assert_eq!(next(m), (1, r2));
            write_frame(m, 1, &done()).unwrap();
            for t in 1..=3 {
                assert_eq!(next(m), (2, grant(t)));
            }
            assert_eq!(next(m), (3, invoke()));
            write_frame(m, 3, &done()).unwrap();
            for t in 4..=5 {
                assert_eq!(next(m), (2, grant(t)));
            }
            assert_eq!(next(m), (4, Frame::Stats));
            write_frame(m, 4, &Frame::StatsReply { items: vec![] }).unwrap();
            assert_eq!(read_frame(m).unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
        });
        let mut first = open(&chan, service::INVOKE);
        write_frame(&mut first, 1, &invoke()).unwrap();
        assert_eq!(read_frame(&mut first).unwrap(), (1, Frame::HostCall { call_id: 0, call }));
        // While the loop waits for the host call's result: settings, a request, settings — the
        // stream of settings ended and let go of — and a short exchange, in that order on the wire.
        let mut cfg = open(&chan, service::CONFIG);
        for t in 1..=3 {
            write_frame(&mut cfg, 2, &grant(t)).unwrap();
        }
        cfg.flush().unwrap();
        let mut second = open(&chan, service::INVOKE);
        write_frame(&mut second, 3, &invoke()).unwrap();
        second.flush().unwrap();
        for t in 4..=5 {
            write_frame(&mut cfg, 2, &grant(t)).unwrap();
        }
        cfg.finish().unwrap();
        cfg.flush().unwrap();
        drop(cfg);
        let mut stats = open(&chan, service::CALL);
        write_frame(&mut stats, 4, &Frame::Stats).unwrap();
        stats.finish().unwrap();
        stats.flush().unwrap();
        write_frame(&mut first, 1, &result).unwrap();
        assert_eq!(read_frame(&mut first).unwrap(), (1, done()));
        assert_eq!(read_frame(&mut second).unwrap(), (3, done()));
        assert!(matches!(read_frame(&mut stats).unwrap(), (4, Frame::StatsReply { .. })));
        assert!(ended(&mut stats));
        let seen = *counts.lock().unwrap();
        assert_eq!((seen.opened, seen.failed, seen.frames_in, seen.frames_out, seen.unrouted), (4, 0, 9, 4, 0));
        chan.close(0);
        node.join().unwrap();
    }
}
