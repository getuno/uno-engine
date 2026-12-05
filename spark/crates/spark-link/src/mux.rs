// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Many exchanges at once over one session (docs/CONTROL_CHANNEL.md §5): streams with credit.
//!
//! The link used to carry one exchange at a time: a 10 MiB upload held the usage pull, the
//! certificate and the timers behind it. Here every exchange is a **stream** — a pair of byte
//! queues with its own flow control — and the sender picks what goes into each record: small
//! exchanges before bulk ones, bulk never starved. A receiver that is slow on one stream stops
//! that stream only: its sender runs out of credit and sends the others.
//!
//! This is a state machine without I/O, clocks or threads (`no_std` + `alloc`), the same for the
//! broker PD and the gateway. Its owner
//! * hands every received [`REC_MUX`](crate::REC_MUX) record's data to [`Mux::on_frame`] — an
//!   `Err` there means the peer broke the protocol and the session must end;
//! * asks [`Mux::next_frame`] for the next frame whenever the transport has room for a record,
//!   and seals it as one `REC_MUX` record;
//! * serves the streams: [`Mux::open`], [`Mux::send`], [`Mux::finish`], [`Mux::read`],
//!   [`Mux::reset`], and [`Mux::event`] for what the peer did.
//!
//! ```text
//!   frame:  sid u32 LE | kind u8 | flags u8 | body                     (6 + at most 16 377 bytes)
//!   DATA    flags SYN (the stream's first frame: the body starts with the service byte),
//!           FIN (the sender will send no more), BULK (with SYN: low priority)
//!   WINDOW  body u32 LE: so many more DATA bytes the receiver takes on this stream
//!   RESET   body u8: why the stream is over, both ways
//! ```
//!
//! Stream numbers: the session's initiator opens odd ones from 1, the responder even ones from 2,
//! upwards only, and streams are opened on the wire in the order of their numbers. Opening costs
//! no round trip. Memory is bounded: a stream buffers at most a window each way, and each side
//! has at most `max_streams` of its own not yet finished on the wire (a stream finished both ways
//! that the local application has not read to its end stays until it does, or closes it).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

/// Bytes of a frame before its body.
pub const HDR: usize = 6;
/// Largest body: a frame is the data of one record.
pub const MAX_BODY: usize = crate::MAX_DATA - HDR;
/// Bytes of DATA a sender may have under way on one stream before the receiver grants more. Both
/// ends of a version-1 session use this number.
pub const WINDOW: u32 = 256 << 10;
/// Streams one side may have open at a time (each side counts those it opened).
pub const MAX_STREAMS: usize = 16;
/// [`Mux::next_frame`] makes no frame for less room than this.
pub const MIN_ROOM: usize = 64;

const T_DATA: u8 = 0;
const T_WINDOW: u8 = 1;
const T_RESET: u8 = 2;

pub const F_SYN: u8 = 0x01;
pub const F_FIN: u8 = 0x02;
pub const F_BULK: u8 = 0x04;

/// RESET: not taken — too many streams, or no such service.
pub const RESET_REFUSED: u8 = 1;
/// RESET: the application gave the exchange up.
pub const RESET_CANCEL: u8 = 2;
/// RESET: the stream's own protocol was broken (a frame that does not decode, too large).
pub const RESET_ERROR: u8 = 3;
/// Never on the wire: the session ended under the stream ([`Mux::link_down`]).
pub const RESET_LINK: u8 = 4;

/// The services of the control channel (the first byte of a stream; CONTROL_CHANNEL §2, §5.2).
pub mod service {
    /// One request frame, one answer frame.
    pub const CALL: u8 = 1;
    /// Frames without an answer, in order, for the life of the session.
    pub const CONFIG: u8 = 2;
    /// An artifact upload.
    pub const BULK: u8 = 3;
    /// Opened by the node: its hello, state, usage and logs.
    pub const REPORT: u8 = 4;
    /// One invocation on the gateway's path.
    pub const INVOKE: u8 = 5;
}

/// After this many frames of small streams in a row one bulk frame goes out of turn.
const BULK_EVERY: u32 = 16;
/// Control frames (WINDOW, RESET) waiting to be sent, at most. A stream has at most one waiting
/// (grants add up, a RESET takes the place of a grant), and this end's own streams leave no more
/// than one each behind — so more than this is the peer opening streams faster than their
/// refusals go out, whoever refuses them (the limit here, or the owner's [`Mux::reset`]): a
/// violation, and the session ends.
const CTL_MAX: usize = 1024;

/// Which end of the session this is: decides the stream numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// See [`WINDOW`]. Both ends must use the same value (tests use small ones).
    pub window: u32,
    /// See [`MAX_STREAMS`].
    pub max_streams: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config { window: WINDOW, max_streams: MAX_STREAMS }
    }
}

/// The peer broke the protocol: the session must end. The text is for the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation(pub &'static str);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// No such stream: never opened, closed, or reset (see the `Reset` event).
    NoStream,
    /// `max_streams` of ours are open.
    TooMany,
    /// The stream numbers of this session are used up.
    Exhausted,
    /// `send` after `finish`.
    Finished,
}

/// What the peer did, in the order it did it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The peer opened a stream. Refuse a service that is not served with
    /// [`Mux::reset`]`(id, RESET_REFUSED)`.
    Opened { id: u32, service: u8, bulk: bool },
    /// Bytes or the end of the stream wait in [`Mux::read`]. Not repeated until `read` has said
    /// `Pending`.
    Readable(u32),
    /// A `send` that took less than it was given can go on.
    Writable(u32),
    /// The stream is over and forgotten: the peer reset it, or the session ended (`RESET_LINK`).
    Reset { id: u32, code: u8 },
    /// The peer finished its side and then let the stream go: it will not read ours. What it
    /// sent is still there to be read ([`Mux::read`], to its end); nothing more can be sent
    /// (`send` says `NoStream`). A request whose sender does not wait for the answer.
    Left { id: u32, code: u8 },
}

/// The result of [`Mux::read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// So many bytes were copied.
    Bytes(usize),
    /// Nothing now; a `Readable` event comes when there is.
    Pending,
    /// The peer finished its side and everything was read.
    End,
}

struct Stream {
    bulk: bool,
    // ---- what we send
    tx: VecDeque<u8>,
    /// DATA bytes the peer still takes.
    tx_credit: u32,
    /// Our first frame carries SYN and the service (streams the peer opened: nothing to announce).
    syn: Option<u8>,
    fin_queued: bool,
    fin_sent: bool,
    /// A `send` was cut short: say `Writable` when half the buffer is free.
    want_write: bool,
    // ---- what we receive
    rx: VecDeque<u8>,
    /// DATA bytes the peer may still send as far as it can know.
    rx_credit: u32,
    /// Read by the application since the last WINDOW.
    rx_consumed: u32,
    rx_fin: bool,
    /// The application saw `Read::End`.
    end_seen: bool,
    /// A `Readable` event is out and `read` has not said `Pending` since.
    told_readable: bool,
    /// The application let go of it ([`Mux::release`]): what still arrives is dropped.
    released: bool,
    /// The peer let go of it after its FIN ([`Event::Left`]): only reading is left.
    left: bool,
}

impl Stream {
    fn new(bulk: bool, syn: Option<u8>, window: u32) -> Stream {
        Stream {
            bulk,
            tx: VecDeque::new(),
            tx_credit: window,
            syn,
            fin_queued: false,
            fin_sent: false,
            want_write: false,
            rx: VecDeque::new(),
            rx_credit: window,
            rx_consumed: 0,
            rx_fin: false,
            end_seen: false,
            told_readable: false,
            released: false,
            left: false,
        }
    }

    /// Has a DATA frame to send now.
    fn sendable(&self) -> bool {
        self.syn.is_some() || (!self.tx.is_empty() && self.tx_credit > 0) || (self.fin_queued && !self.fin_sent && self.tx.is_empty())
    }

    /// Not finished on the wire yet. Only these count against the limit of streams: both ends
    /// see a stream finish on the wire in the same order relative to the next one's opening,
    /// while how soon each application reads its last bytes is its own business.
    fn on_wire(&self) -> bool {
        !(self.fin_sent && self.rx_fin)
    }

    /// Both sides finished and the application knows.
    fn done(&self) -> bool {
        self.fin_sent && self.rx_fin && self.rx.is_empty() && self.end_seen
    }
}

pub struct Mux {
    role: Role,
    cfg: Config,
    streams: BTreeMap<u32, Stream>,
    /// The next stream number we open.
    next_local: u32,
    /// The highest stream number the peer opened (0: none yet).
    last_peer: u32,
    /// WINDOW and RESET frames to send, in the order they were asked for: (stream, kind, value)
    /// under a running number; and where each stream's one frame is (`ctl_of`), so that adding
    /// to it, replacing it and dropping it cost the same however many wait.
    ctl: BTreeMap<u64, (u32, u8, u32)>,
    ctl_of: BTreeMap<u32, u64>,
    ctl_seq: u64,
    /// The peer broke the protocol where no frame of its was at hand to answer for it (see
    /// [`CTL_MAX`]): said by the next [`Mux::on_frame`], and by [`Mux::violation`].
    broken: Option<Violation>,
    events: VecDeque<Event>,
    /// Round-robin positions: the stream served last, small and bulk.
    rr_small: u32,
    rr_bulk: u32,
    /// Frames of small streams sent in a row while a bulk stream waited.
    small_run: u32,
    /// Counters for the owner's status line.
    pub frames_in: u64,
    pub frames_out: u64,
    pub refused: u64,
}

impl Mux {
    pub fn new(role: Role, cfg: Config) -> Mux {
        Mux {
            role,
            cfg,
            streams: BTreeMap::new(),
            next_local: if role == Role::Initiator { 1 } else { 2 },
            last_peer: 0,
            ctl: BTreeMap::new(),
            ctl_of: BTreeMap::new(),
            ctl_seq: 0,
            broken: None,
            events: VecDeque::new(),
            rr_small: 0,
            rr_bulk: 0,
            small_run: 0,
            frames_in: 0,
            frames_out: 0,
            refused: 0,
        }
    }

    fn ours(&self, id: u32) -> bool {
        (id % 2 == 1) == (self.role == Role::Initiator)
    }

    /// A number that was a stream once (or still is): frames for it that find no stream are late,
    /// not wrong.
    fn seen(&self, id: u32) -> bool {
        if self.ours(id) { id < self.next_local } else { id <= self.last_peer }
    }

    fn count(&self, ours: bool) -> usize {
        self.streams.iter().filter(|(id, s)| self.ours(**id) == ours && s.on_wire()).count()
    }

    /// Streams open now (both sides').
    pub fn streams(&self) -> usize {
        self.streams.len()
    }

    /// Bytes buffered in both directions over all streams (the owner's status line, the tests).
    pub fn buffered(&self) -> usize {
        self.streams.values().map(|s| s.tx.len() + s.rx.len()).sum()
    }

    // ------------------------------------------------------------------ the application's side

    /// Open a stream of `service`; `bulk`: its data goes after the small streams'. Nothing is sent
    /// until [`Mux::next_frame`]; the first frame carries whatever was queued by then.
    pub fn open(&mut self, service: u8, bulk: bool) -> Result<u32, StreamError> {
        if self.count(true) >= self.cfg.max_streams {
            return Err(StreamError::TooMany);
        }
        let id = self.next_local;
        // Two below the top: `id + 1` is used as a range bound.
        if id >= u32::MAX - 2 {
            return Err(StreamError::Exhausted);
        }
        self.next_local += 2;
        self.streams.insert(id, Stream::new(bulk, Some(service), self.cfg.window));
        Ok(id)
    }

    /// Queue bytes on a stream. Returns how many were taken — fewer than given when the stream's
    /// buffer (one window) is full; a [`Event::Writable`] says when to go on.
    pub fn send(&mut self, id: u32, data: &[u8]) -> Result<usize, StreamError> {
        let window = self.cfg.window as usize;
        let s = self.streams.get_mut(&id).ok_or(StreamError::NoStream)?;
        if s.left {
            return Err(StreamError::NoStream);
        }
        if s.fin_queued {
            return Err(StreamError::Finished);
        }
        let n = data.len().min(window.saturating_sub(s.tx.len()));
        s.tx.extend(&data[..n]);
        if n < data.len() {
            s.want_write = true;
        }
        Ok(n)
    }

    /// Room in the stream's send buffer now.
    pub fn send_room(&self, id: u32) -> usize {
        self.streams.get(&id).map_or(0, |s| if s.fin_queued { 0 } else { (self.cfg.window as usize).saturating_sub(s.tx.len()) })
    }

    /// Bytes queued on the stream that no frame has taken yet (`None`: no such stream). At 0,
    /// everything said on it so far is in frames made before any frame still to be made.
    pub fn unsent(&self, id: u32) -> Option<usize> {
        self.streams.get(&id).map(|s| s.tx.len())
    }

    /// No more will be sent on this stream: FIN follows the bytes queued. The peer may still send.
    pub fn finish(&mut self, id: u32) -> Result<(), StreamError> {
        let s = self.streams.get_mut(&id).ok_or(StreamError::NoStream)?;
        s.fin_queued = true;
        Ok(())
    }

    /// Copy received bytes out (`buf` must not be empty). Reading is what returns credit to the
    /// peer: a stream that is not read stops at one window, and only that stream.
    pub fn read(&mut self, id: u32, buf: &mut [u8]) -> Result<Read, StreamError> {
        let s = self.streams.get_mut(&id).ok_or(StreamError::NoStream)?;
        let n = buf.len().min(s.rx.len());
        if n == 0 {
            if s.rx.is_empty() && s.rx_fin {
                s.end_seen = true;
                if s.done() {
                    self.streams.remove(&id);
                }
                return Ok(Read::End);
            }
            if s.rx.is_empty() {
                s.told_readable = false;
            }
            return Ok(Read::Pending);
        }
        let (front, back) = s.rx.as_slices();
        let k = n.min(front.len());
        buf[..k].copy_from_slice(&front[..k]);
        buf[k..n].copy_from_slice(&back[..n - k]);
        s.rx.drain(..n);
        self.taken(id, n as u32);
        Ok(Read::Bytes(n))
    }

    /// `n` received bytes left the stream's buffer. Half a window gone: let the peer send that
    /// much more. After its FIN it sends no more.
    fn taken(&mut self, id: u32, n: u32) {
        let window = self.cfg.window;
        let Some(s) = self.streams.get_mut(&id) else { return };
        s.rx_consumed += n;
        if !s.rx_fin && s.rx_consumed >= window / 2 {
            let grant = s.rx_consumed;
            s.rx_credit += grant;
            s.rx_consumed = 0;
            self.push_ctl(id, T_WINDOW, grant);
        }
    }

    /// Bytes waiting in [`Mux::read`] for this stream.
    pub fn readable(&self, id: u32) -> usize {
        self.streams.get(&id).map_or(0, |s| s.rx.len())
    }

    /// End the stream both ways, now: what is buffered is dropped, the peer is told `code`.
    /// Unknown streams are ignored (the peer may have reset it first).
    pub fn reset(&mut self, id: u32, code: u8) {
        if let Some(s) = self.streams.remove(&id) {
            // A stream of ours whose first frame never went out does not exist for the peer; nor
            // does one the peer has let go of.
            if s.syn.is_none() && !s.left {
                self.push_ctl(id, T_RESET, code as u32);
            }
        }
    }

    /// Done with the stream: forget it if both sides have finished, reset it (`RESET_CANCEL`)
    /// otherwise. For an exchange whose answer has been read and whose rest does not matter.
    pub fn close(&mut self, id: u32) {
        match self.streams.get(&id) {
            Some(s) if s.fin_sent && s.rx_fin => {
                self.streams.remove(&id);
            }
            Some(_) => self.reset(id, RESET_CANCEL),
            None => {}
        }
    }

    /// The application has finished its side ([`Mux::finish`]) and will not read the stream
    /// again: what it queued still goes out, FIN last, and then the peer is told that nobody
    /// waits for its side (`RESET_CANCEL` behind the FIN — the peer still reads what was sent,
    /// [`Event::Left`]). What the peer sends meanwhile is dropped as it arrives, and no more
    /// events are said for the stream. A stream that was not finished is reset at once
    /// (`RESET_CANCEL`): half an exchange is of no use to the peer.
    ///
    /// This is how an answer is left to go out, and a request nobody waits to see answered:
    /// [`Mux::close`] at that point would drop the bytes not yet sent. A stream let go never
    /// stays open for a peer that does not finish.
    pub fn release(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        if !s.fin_queued {
            return self.reset(id, RESET_CANCEL);
        }
        s.released = true;
        s.end_seen = true;
        s.want_write = false;
        let dropped = s.rx.len() as u32;
        s.rx.clear();
        if s.done() {
            self.streams.remove(&id);
        } else if s.fin_sent {
            // Everything we had to say is out, and the peer has not finished: it need not.
            self.reset(id, RESET_CANCEL);
        } else {
            self.taken(id, dropped);
        }
    }

    /// The next thing the peer did, if any.
    pub fn event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The session ended: every stream is over (`Reset` events with [`RESET_LINK`]), nothing more
    /// is sent. A new session starts with a new `Mux`.
    pub fn link_down(&mut self) {
        let ids: Vec<u32> = self.streams.iter().filter(|(_, s)| !s.released).map(|(id, _)| *id).collect();
        self.streams.clear();
        self.ctl.clear();
        self.ctl_of.clear();
        for id in ids {
            self.events.push_back(Event::Reset { id, code: RESET_LINK });
        }
    }

    fn push_ctl(&mut self, id: u32, kind: u8, value: u32) {
        if let Some(c) = self.ctl_of.get(&id).and_then(|seq| self.ctl.get_mut(seq)) {
            match (c.1, kind) {
                // A second grant for a stream whose first has not gone out yet: one frame for both.
                (T_WINDOW, T_WINDOW) => c.2 = c.2.saturating_add(value),
                // The stream is over: no grant for it is worth sending.
                (_, T_RESET) => (c.1, c.2) = (T_RESET, value),
                _ => {}
            }
            return;
        }
        if self.ctl.len() >= CTL_MAX {
            self.broken.get_or_insert(Violation("too many streams opened to be refused"));
            return;
        }
        self.ctl_seq += 1;
        self.ctl.insert(self.ctl_seq, (id, kind, value));
        self.ctl_of.insert(id, self.ctl_seq);
    }

    /// The stream's waiting control frame is not to be sent (the peer ended the stream itself).
    fn drop_ctl(&mut self, id: u32) {
        if let Some(seq) = self.ctl_of.remove(&id) {
            self.ctl.remove(&seq);
        }
    }

    /// The peer broke the protocol in a way only this end's own doing brought out (it opened
    /// streams faster than the refusals the owner answered them with could go out): the session
    /// must end. [`Mux::on_frame`] says the same on the peer's next frame; an owner that resets
    /// streams asks here after it has, and need not wait for that frame.
    pub fn violation(&self) -> Option<Violation> {
        self.broken
    }

    // ------------------------------------------------------------------ the transport's side

    /// Something to send now.
    pub fn wants_send(&self) -> bool {
        !self.ctl.is_empty() || self.streams.values().any(Stream::sendable)
    }

    fn pick(&self, bulk: bool, after: u32) -> Option<u32> {
        let from = after.saturating_add(1);
        self.streams.range(from..).chain(self.streams.range(..from)).find(|(_, s)| s.bulk == bulk && s.sendable()).map(|(id, _)| *id)
    }

    /// Append the next frame — at most `room` bytes of it — to `out`. `false`: nothing to send, or
    /// `room` is under [`MIN_ROOM`]. Order: WINDOW and RESET first, then the opening frames of new
    /// streams, then the small streams in turn, then the bulk ones in turn; a bulk stream that has
    /// waited through [`BULK_EVERY`] small frames gets one frame out of turn.
    pub fn next_frame(&mut self, out: &mut Vec<u8>, room: usize) -> bool {
        if room < MIN_ROOM {
            return false;
        }
        if let Some((_, (id, kind, value))) = self.ctl.pop_first() {
            self.ctl_of.remove(&id);
            out.extend_from_slice(&id.to_le_bytes());
            out.push(kind);
            out.push(0);
            if kind == T_WINDOW {
                out.extend_from_slice(&value.to_le_bytes());
            } else {
                out.push(value as u8);
            }
            self.frames_out += 1;
            return true;
        }
        // Streams are opened on the wire in the order of their numbers (the peer tells a late frame
        // from a wrong one by the highest number it has seen): the first frame of a stream goes
        // out of turn, lowest number first. At most one such frame per stream.
        let opening = self.streams.iter().find(|(_, s)| s.syn.is_some()).map(|(id, _)| *id);
        let small = self.pick(false, self.rr_small);
        let bulk = self.pick(true, self.rr_bulk);
        let id = match (small, bulk) {
            _ if opening.is_some() => opening.unwrap_or(0),
            (Some(_), Some(b)) if self.small_run >= BULK_EVERY => {
                self.small_run = 0;
                self.rr_bulk = b;
                b
            }
            (Some(s), b) => {
                self.small_run = if b.is_some() { self.small_run + 1 } else { 0 };
                self.rr_small = s;
                s
            }
            (None, Some(b)) => {
                self.small_run = 0;
                self.rr_bulk = b;
                b
            }
            (None, None) => return false,
        };
        let window = self.cfg.window as usize;
        let Some(s) = self.streams.get_mut(&id) else { return false };
        let mut flags = 0;
        let mut body_room = room.min(HDR + MAX_BODY) - HDR;
        let service = s.syn.take();
        if service.is_some() {
            flags |= F_SYN | if s.bulk { F_BULK } else { 0 };
            body_room -= 1;
        }
        // An upload's opening frame is out of turn (see above): it carries no data.
        let n = if service.is_some() && s.bulk { 0 } else { s.tx.len().min(s.tx_credit as usize).min(body_room) };
        if s.fin_queued && !s.fin_sent && n == s.tx.len() {
            flags |= F_FIN;
            s.fin_sent = true;
        }
        out.extend_from_slice(&id.to_le_bytes());
        out.push(T_DATA);
        out.push(flags);
        if let Some(sv) = service {
            out.push(sv);
        }
        let (front, back) = s.tx.as_slices();
        let k = n.min(front.len());
        out.extend_from_slice(&front[..k]);
        out.extend_from_slice(&back[..n - k]);
        s.tx.drain(..n);
        s.tx_credit -= n as u32;
        if s.want_write && s.tx.len() <= window / 2 {
            s.want_write = false;
            self.events.push_back(Event::Writable(id));
        }
        if s.done() {
            self.streams.remove(&id);
        } else if s.released && s.fin_sent {
            // Let go, and the last of it has just gone out: the peer need not finish its side.
            // The RESET is the next frame, behind this FIN.
            self.reset(id, RESET_CANCEL);
        }
        self.frames_out += 1;
        true
    }

    /// One frame from the peer (the data of a `REC_MUX` record). `Err`: the peer broke the
    /// protocol — end the session; nothing here panics on any input.
    pub fn on_frame(&mut self, frame: &[u8]) -> Result<(), Violation> {
        if let Some(v) = self.broken {
            return Err(v);
        }
        self.frame_in(frame)?;
        self.broken.map_or(Ok(()), Err)
    }

    fn frame_in(&mut self, frame: &[u8]) -> Result<(), Violation> {
        if frame.len() < HDR {
            return Err(Violation("a frame shorter than its header"));
        }
        let id = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let (kind, flags, body) = (frame[4], frame[5], &frame[HDR..]);
        if id == 0 {
            return Err(Violation("stream 0"));
        }
        self.frames_in += 1;
        match kind {
            T_DATA => self.on_data(id, flags, body),
            T_WINDOW => {
                let Ok(b) = <[u8; 4]>::try_from(body) else { return Err(Violation("a WINDOW frame of the wrong length")) };
                let grant = u32::from_le_bytes(b);
                let (window, seen) = (self.cfg.window, self.seen(id));
                match self.streams.get_mut(&id) {
                    Some(s) => match s.tx_credit.checked_add(grant) {
                        // The receiver only returns what it took: the credit never exceeds a window.
                        Some(c) if c <= window => s.tx_credit = c,
                        _ => return Err(Violation("a WINDOW frame grants more than a window")),
                    },
                    None if seen => {}
                    None => return Err(Violation("a WINDOW frame for a stream never opened")),
                }
                Ok(())
            }
            T_RESET => {
                let [code] = body else { return Err(Violation("a RESET frame of the wrong length")) };
                if self.streams.contains_key(&id) {
                    self.drop_ctl(id);
                }
                if let Some(s) = self.streams.get_mut(&id) {
                    if s.rx_fin && !s.released && !(s.rx.is_empty() && s.end_seen) {
                        // The peer said all it had to and does not wait for our side: what it
                        // said is still read; our side is over.
                        s.left = true;
                        s.tx.clear();
                        s.syn = None;
                        s.fin_queued = true;
                        s.fin_sent = true;
                        s.want_write = false;
                        self.events.push_back(Event::Left { id, code: *code });
                    } else {
                        let released = s.released;
                        self.streams.remove(&id);
                        if !released {
                            self.events.push_back(Event::Reset { id, code: *code });
                        }
                    }
                } else if !self.seen(id) {
                    return Err(Violation("a RESET frame for a stream never opened"));
                }
                Ok(())
            }
            _ => Err(Violation("a frame of an unknown kind")),
        }
    }

    fn on_data(&mut self, id: u32, flags: u8, body: &[u8]) -> Result<(), Violation> {
        let fin = flags & F_FIN != 0;
        if flags & F_SYN != 0 {
            if self.ours(id) {
                return Err(Violation("the peer opened a stream with one of our numbers"));
            }
            if id <= self.last_peer {
                return Err(Violation("the peer opened a stream number again"));
            }
            let Some((&service, data)) = body.split_first() else { return Err(Violation("an opening frame without a service")) };
            self.last_peer = id;
            // The second bound: streams the peer let go of and nobody here has read yet do not
            // count as open, and must not pile up either.
            if self.count(false) >= self.cfg.max_streams || self.streams.len() >= 4 * self.cfg.max_streams {
                // Refused, and the session goes on: what the peer still sends for it is late.
                self.refused += 1;
                // Bounded: [`CTL_MAX`].
                self.push_ctl(id, T_RESET, RESET_REFUSED as u32);
                return Ok(());
            }
            let bulk = flags & F_BULK != 0;
            let mut s = Stream::new(bulk, None, self.cfg.window);
            if data.len() > s.rx_credit as usize {
                return Err(Violation("more data than the stream's credit"));
            }
            s.rx_credit -= data.len() as u32;
            s.rx.extend(data);
            s.rx_fin = fin;
            self.events.push_back(Event::Opened { id, service, bulk });
            if !data.is_empty() || fin {
                s.told_readable = true;
                self.events.push_back(Event::Readable(id));
            }
            self.streams.insert(id, s);
            return Ok(());
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return if self.seen(id) { Ok(()) } else { Err(Violation("data for a stream never opened")) };
        };
        if s.rx_fin {
            return Err(Violation("data after the end of a stream"));
        }
        if body.len() > s.rx_credit as usize {
            return Err(Violation("more data than the stream's credit"));
        }
        s.rx_credit -= body.len() as u32;
        s.rx_fin = fin;
        if s.released {
            // Nobody reads it: dropped, and the peer may send on.
            if s.done() {
                self.streams.remove(&id);
            } else {
                self.taken(id, body.len() as u32);
            }
            return Ok(());
        }
        s.rx.extend(body);
        if (!body.is_empty() || fin) && !s.told_readable {
            s.told_readable = true;
            self.events.push_back(Event::Readable(id));
        }
        Ok(())
    }
}
