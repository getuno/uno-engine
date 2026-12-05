// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The control channel's end for a program with threads (docs/CONTROL_CHANNEL.md §5, §6): the
//! gateway, and the model that stands in for a node. One session over one TCP connection, many
//! streams over it ([`crate::mux`]); each stream is a [`Stream`] that reads and writes like a
//! socket of its own, so an exchange is "open, write the request, finish, read the answer" in
//! whichever thread needs it, and a long upload in one thread holds no other thread up.
//!
//! ```text
//!   the application's threads          the channel's two threads              the socket
//!   Stream::write ─► mux (buffer) ─► writer: one frame at a time ─► REC_MUX ─►
//!   Stream::read  ◄─ mux (buffer) ◄─ reader: one record at a time ◄─────────────
//! ```
//!
//! The writer asks the multiplexer for one frame whenever the socket takes more: that is where
//! "short exchanges before long ones" is decided, so nothing here queues frames of its own. A
//! short exchange waits for one record and for what the socket already holds — keep the socket's
//! send buffer small (the gateway: `SO_SNDBUF` of one window) where the path is slow.
//!
//! Liveness is the link's as before (`client.rs`): a ping after `ping_after` of silence, the
//! session is dead after `dead_after` with nothing received. When the session ends — the peer
//! closed it, the path died, the peer broke the protocol — every stream fails with the reason and
//! nothing is repeated here: what to send again on the next session is the application's to know
//! (§6). [`Backoff`] spaces the attempts to connect again.

extern crate std;
use std::boxed::Box;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::format;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::string::String;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::vec::Vec;

use crate::accept::{Accept, Hello2, Proto};
use crate::dial::{Dial, Dialled, Via};
use crate::duplex::{is_timeout, random32};
use crate::mux::{self, Event, Mux, Role};
use crate::{Error, FEAT_MUX, MAX_DATA, MSG1_LEN, REC_CLOSE, REC_DATA, REC_MUX, REC_PING, REC_PONG, RecordBuf, RecvHalf, SendHalf, Session};

/// How this end behaves.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The multiplexer's numbers. Both ends must use the same window.
    pub mux: mux::Config,
    /// Silence — nothing received — after which a ping is sent (`None`: never). Either end
    /// answers a ping.
    pub ping_after: Option<Duration>,
    /// Nothing received for this long: the session is dead (`None`: wait forever).
    pub dead_after: Option<Duration>,
    /// Streams the peer opens are kept for [`Chan::accept`]. `false`: they are refused at once
    /// (an end that only opens).
    pub accept: bool,
    /// How long a write to the socket may make no progress before the path is taken for dead.
    pub write_stall: Option<Duration>,
}

impl Config {
    /// The gateway's end: pings, serves no streams of the peer unless asked to.
    pub fn initiator() -> Config {
        Config { mux: mux::Config::default(), ping_after: Some(crate::client::PING_AFTER), dead_after: Some(crate::client::DEAD_AFTER), accept: false, write_stall: Some(Duration::from_secs(30)) }
    }

    /// The node's end: answers pings, takes the streams the gateway opens. A gateway that is
    /// gone without a word (its machine died, the path was cut: no FIN ever comes) must not
    /// leave the session and its threads here for good, so this end watches too — slower than
    /// the gateway: a live gateway that hears nothing pings after [`crate::client::PING_AFTER`],
    /// so twice that with nothing heard is already odd. Then this end asks itself (a gateway
    /// that only listens — the node's reports trickling in, nothing to say back — hears plenty
    /// and never pings; a timer alone would end that healthy session), and after as long again
    /// without a sound the session is over.
    pub fn responder() -> Config {
        let ping = 2 * crate::client::PING_AFTER;
        Config { mux: mux::Config::default(), ping_after: Some(ping), dead_after: Some(2 * ping), accept: true, write_stall: Some(Duration::from_secs(30)) }
    }
}

/// Why the session ended.
#[derive(Clone, Debug)]
struct Down {
    kind: io::ErrorKind,
    why: String,
    /// The peer closed the session because another one took its place.
    displaced: bool,
}

impl Down {
    fn err(&self) -> io::Error {
        io::Error::new(self.kind, format!("the control channel's session ended: {}", self.why))
    }
}

struct St {
    mux: Mux,
    /// Streams the peer opened that [`Chan::accept`] has not handed out yet: id, service, bulk.
    incoming: VecDeque<(u32, u8, bool)>,
    /// Streams that have a [`Stream`] in the application's hands.
    held: BTreeSet<u32>,
    /// How a held stream ended under its handle (the RESET code), until the handle is dropped.
    ended: BTreeMap<u32, u8>,
    /// Streams the peer let go of after finishing its side (the code it gave): still read, no
    /// longer written. Until the stream's handle is dropped.
    left: BTreeMap<u32, u8>,
    down: Option<Down>,
    /// For the writer: a pong to send, a ping to send, a close record to end with.
    pong: Option<[u8; 8]>,
    ping: bool,
    close: Option<u8>,
    ping_seq: u64,
    /// Threads waiting in [`Chan::open`] for a free stream.
    waiting_open: usize,
    /// Threads waiting in [`Stream::flush`] for the writer to take what they queued.
    waiting_flush: usize,
    /// Threads waiting in [`Chan::probe`] for a sign of life.
    probing: usize,
    /// When the last record came from the peer.
    rx_at: Instant,
}

struct Shared {
    st: Mutex<St>,
    /// The application's threads: a stream readable, writable, over; a stream to accept; down.
    cv: Condvar,
    /// The writer thread: something to send.
    wcv: Condvar,
    sock: TcpStream,
    cfg: Config,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, St> {
        // A thread that panicked while holding the lock left the multiplexer as it was between
        // two calls: still consistent.
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The multiplexer's news, into what the application's threads look at. Call after anything
    /// that can make events (a frame in, a frame out).
    fn news(&self, st: &mut St) {
        let mut any = st.waiting_open > 0 || st.waiting_flush > 0;
        while let Some(ev) = st.mux.event() {
            any = true;
            match ev {
                Event::Opened { id, service, bulk } => {
                    if self.cfg.accept {
                        st.incoming.push_back((id, service, bulk));
                    } else {
                        st.mux.reset(id, mux::RESET_REFUSED);
                    }
                }
                Event::Readable(_) | Event::Writable(_) => {}
                Event::Reset { id, code } => {
                    st.incoming.retain(|s| s.0 != id);
                    if st.held.contains(&id) {
                        st.ended.insert(id, code);
                    }
                }
                // What the peer sent is still read; writing is over, and the handle says why.
                Event::Left { id, code } => {
                    st.left.insert(id, code);
                }
            }
        }
        if any {
            self.cv.notify_all();
        }
        if st.mux.wants_send() {
            self.wcv.notify_one();
        }
    }

    /// The session is over, for `why`. The first reason stays.
    fn down(&self, kind: io::ErrorKind, why: String) {
        let mut st = self.lock();
        if st.down.is_none() {
            let displaced = kind == io::ErrorKind::ConnectionReset && why == DISPLACED;
            st.down = Some(Down { kind, why, displaced });
            st.mux.link_down();
            self.news(&mut st);
        }
        drop(st);
        let _ = self.sock.shutdown(Shutdown::Both);
        self.cv.notify_all();
        self.wcv.notify_all();
    }

    /// One record from the peer.
    fn on_record(&self, kind: u8, data: &[u8]) -> Result<(), (io::ErrorKind, String)> {
        let mut st = self.lock();
        st.rx_at = Instant::now();
        if st.probing > 0 {
            self.cv.notify_all();
        }
        match kind {
            REC_MUX => {
                if let Err(v) = st.mux.on_frame(data) {
                    return Err((io::ErrorKind::InvalidData, format!("the peer broke the stream protocol: {}", v.0)));
                }
                self.news(&mut st);
                // What `news` refused may have been one stream too many to refuse.
                if let Some(v) = st.mux.violation() {
                    return Err((io::ErrorKind::InvalidData, format!("the peer broke the stream protocol: {}", v.0)));
                }
            }
            REC_PING => {
                let mut echo = [0u8; 8];
                let n = data.len().min(8);
                echo[..n].copy_from_slice(&data[..n]);
                st.pong = Some(echo);
                self.wcv.notify_one();
            }
            REC_CLOSE => {
                let why = data.first().copied().unwrap_or(0);
                let text = if why == crate::CLOSE_DISPLACED { String::from(DISPLACED) } else { format!("the peer closed it (reason {why})") };
                return Err((io::ErrorKind::ConnectionReset, text));
            }
            // §4: a session with streams has no plain data.
            REC_DATA => return Err((io::ErrorKind::InvalidData, String::from("a plain data record in a session with streams"))),
            _ => {} // a pong, or a kind from a newer peer
        }
        Ok(())
    }
}

const DISPLACED: &str = "the peer closed it: another gateway's session took its place";

fn link_err(e: Error) -> (io::ErrorKind, String) {
    let what = match e {
        Error::Auth => "a record failed authentication (the stream was changed, replayed or reordered)",
        Error::Format => "out of step (not a record of this protocol)",
        Error::Exhausted => "the record counter is used up",
    };
    (io::ErrorKind::InvalidData, String::from(what))
}

/// Reads records until the session ends.
struct Reader {
    sh: Arc<Shared>,
    sock: TcpStream,
    half: RecvHalf,
    rec: RecordBuf,
    last_rx: Instant,
}

impl Reader {
    /// The next record, opened: its kind and data.
    fn record(&mut self) -> Result<(u8, Vec<u8>), (io::ErrorKind, String)> {
        let mut tmp = [0u8; 4096];
        loop {
            let want = self.rec.want();
            if want == 0 {
                break;
            }
            let n = want.min(tmp.len());
            match self.sock.read(&mut tmp[..n]) {
                Ok(0) => return Err((io::ErrorKind::UnexpectedEof, String::from("the peer closed the connection"))),
                Ok(k) => {
                    self.last_rx = Instant::now();
                    self.rec.push(&tmp[..k]).map_err(link_err)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_timeout(&e) => {
                    let cfg = &self.sh.cfg;
                    if cfg.dead_after.is_some_and(|d| self.last_rx.elapsed() >= d) {
                        return Err((io::ErrorKind::TimedOut, String::from("nothing came from the peer: the path is dead")));
                    }
                    if cfg.ping_after.is_some() {
                        self.sh.lock().ping = true;
                        self.sh.wcv.notify_one();
                    }
                }
                Err(e) => return Err((e.kind(), format!("reading from the peer: {e}"))),
            }
        }
        let body = self.rec.body().ok_or_else(|| link_err(Error::Format))?;
        let (kind, data) = self.half.open(body).map_err(link_err)?;
        let data = data.to_vec();
        self.rec.clear();
        Ok((kind, data))
    }

    fn run(mut self) {
        loop {
            let got = self.record().and_then(|(kind, data)| self.sh.on_record(kind, &data));
            if let Err((kind, why)) = got {
                self.sh.down(kind, why);
                return;
            }
        }
    }
}

/// Writes what the multiplexer and the pings have to say, one record at a time.
fn writer(sh: Arc<Shared>, mut sock: TcpStream, mut half: SendHalf) {
    let (mut frame, mut out) = (Vec::with_capacity(MAX_DATA), Vec::with_capacity(MAX_DATA + 64));
    loop {
        let mut st = sh.lock();
        while st.down.is_none() && st.pong.is_none() && !st.ping && st.close.is_none() && !st.mux.wants_send() {
            st = sh.cv_writer(st);
        }
        if st.down.is_some() {
            return;
        }
        let (pong, ping, close) = (st.pong.take(), std::mem::take(&mut st.ping), st.close);
        let seq = st.ping_seq;
        st.ping_seq += u64::from(ping);
        frame.clear();
        // A close record goes after what was queued before it: an answer is not cut off by it.
        let has_frame = st.mux.next_frame(&mut frame, MAX_DATA);
        if has_frame {
            sh.news(&mut st);
        }
        let closing = close.filter(|_| !has_frame && !st.mux.wants_send());
        drop(st);

        out.clear();
        let mut sealed = Ok(());
        if let Some(echo) = pong {
            sealed = sealed.and_then(|_| half.seal(REC_PONG, &echo, &mut out));
        }
        if ping {
            sealed = sealed.and_then(|_| half.seal(REC_PING, &seq.to_le_bytes(), &mut out));
        }
        if has_frame {
            sealed = sealed.and_then(|_| half.seal(REC_MUX, &frame, &mut out));
        }
        if let Some(why) = closing {
            sealed = sealed.and_then(|_| half.seal(REC_CLOSE, &[why], &mut out));
        }
        if let Err(e) = sealed {
            let (kind, why) = link_err(e);
            return sh.down(kind, why);
        }
        if let Err(e) = sock.write_all(&out) {
            let why = if is_timeout(&e) { String::from("the peer takes no more bytes: the path is dead") } else { format!("writing to the peer: {e}") };
            return sh.down(e.kind(), why);
        }
        if closing.is_some() {
            return sh.down(io::ErrorKind::NotConnected, String::from("closed by this end"));
        }
    }
}

impl Shared {
    fn cv_writer<'a>(&self, st: MutexGuard<'a, St>) -> MutexGuard<'a, St> {
        self.wcv.wait(st).unwrap_or_else(|e| e.into_inner())
    }
}

/// Ends the session when the last [`Chan`] is dropped (streams alone do not keep it).
struct Life(Arc<Shared>);

impl Drop for Life {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        if st.down.is_none() && st.close.is_none() {
            st.close = Some(0);
        }
        drop(st);
        self.0.wcv.notify_all();
    }
}

/// One session of the control channel. Cheap to clone; every clone is the same session.
#[derive(Clone)]
pub struct Chan {
    sh: Arc<Shared>,
    _life: Arc<Life>,
}

/// Counters of a session, for a status line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Streams open now, both sides'.
    pub streams: usize,
    /// Bytes waiting in the streams' buffers, both directions.
    pub buffered: usize,
    pub frames_in: u64,
    pub frames_out: u64,
    /// Streams of the peer refused for being over the limit.
    pub refused: u64,
}

impl Chan {
    /// Start the two threads over a session whose handshake is done and — on the responder's side
    /// — whose first record has been seen ([`accept`] does both). `first`: records already read
    /// from the socket. The initiator's first record, the one that proves the session keys to the
    /// node, is a ping sent at once.
    fn start(sock: TcpStream, sess: Session, role: Role, cfg: Config, first: Vec<(u8, Vec<u8>)>) -> io::Result<Chan> {
        sock.set_nodelay(true)?;
        sock.set_read_timeout(cfg.ping_after.or(cfg.dead_after))?;
        sock.set_write_timeout(cfg.write_stall)?;
        let (tx, rx) = sess.split();
        let st = St {
            mux: Mux::new(role, cfg.mux),
            incoming: VecDeque::new(),
            held: BTreeSet::new(),
            ended: BTreeMap::new(),
            left: BTreeMap::new(),
            down: None,
            pong: None,
            ping: role == Role::Initiator,
            close: None,
            ping_seq: 0,
            waiting_open: 0,
            waiting_flush: 0,
            probing: 0,
            rx_at: Instant::now(),
        };
        let sh = Arc::new(Shared { st: Mutex::new(st), cv: Condvar::new(), wcv: Condvar::new(), sock: sock.try_clone()?, cfg });
        for (kind, data) in first {
            if let Err((kind, why)) = sh.on_record(kind, &data) {
                return Err(io::Error::new(kind, why));
            }
        }
        let reader = Reader { sh: sh.clone(), sock: sock.try_clone()?, half: rx, rec: RecordBuf::new(), last_rx: Instant::now() };
        let name = if role == Role::Initiator { "link-gw" } else { "link-node" };
        std::thread::Builder::new().name(format!("{name}-rx")).spawn(move || reader.run())?;
        let sh2 = sh.clone();
        std::thread::Builder::new().name(format!("{name}-tx")).spawn(move || writer(sh2, sock, tx))?;
        Ok(Chan { _life: Arc::new(Life(sh.clone())), sh })
    }

    /// Open a stream of `service` ([`mux::service`]); `bulk`: its data goes after the short
    /// exchanges'. When this end has as many streams open as the session allows, waits for one to
    /// finish — up to `wait` (`None`: as long as it takes).
    pub fn open(&self, service: u8, bulk: bool, wait: Option<Duration>) -> io::Result<Stream> {
        let deadline = wait.map(|w| Instant::now() + w);
        let mut st = self.sh.lock();
        loop {
            if let Some(d) = &st.down {
                return Err(d.err());
            }
            match st.mux.open(service, bulk) {
                Ok(id) => {
                    st.held.insert(id);
                    return Ok(Stream { sh: self.sh.clone(), id, service, bulk, finished: false, eof: false, read_timeout: None, write_timeout: None });
                }
                Err(mux::StreamError::TooMany) => {}
                Err(e) => return Err(io::Error::other(format!("no stream can be opened on this session: {e:?}"))),
            }
            st.waiting_open += 1;
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            st.waiting_open -= 1;
            if timed_out {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "every stream of the session is busy"));
            }
        }
    }

    /// The next stream the peer opened. `Ok(None)`: none within `wait`. `Err`: the session ended.
    pub fn accept(&self, wait: Option<Duration>) -> io::Result<Option<Stream>> {
        let deadline = wait.map(|w| Instant::now() + w);
        let mut st = self.sh.lock();
        loop {
            if let Some((id, service, bulk)) = st.incoming.pop_front() {
                st.held.insert(id);
                return Ok(Some(Stream { sh: self.sh.clone(), id, service, bulk, finished: false, eof: false, read_timeout: None, write_timeout: None }));
            }
            if let Some(d) = &st.down {
                return Err(d.err());
            }
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            if timed_out {
                return Ok(None);
            }
        }
    }

    /// Why the session ended, if it has.
    pub fn down(&self) -> Option<io::Error> {
        self.sh.lock().down.as_ref().map(Down::err)
    }

    /// Wait until the session ends, up to `wait`. `true`: it has ended.
    pub fn wait_down(&self, wait: Option<Duration>) -> bool {
        let deadline = wait.map(|w| Instant::now() + w);
        let mut st = self.sh.lock();
        loop {
            if st.down.is_some() {
                return true;
            }
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            if timed_out {
                return st.down.is_some();
            }
        }
    }

    /// Is the peer there? `Ok` at once if anything came from it within `idle`; otherwise it is
    /// asked (a ping) and has `wait` to say anything at all. For a request that must not be sent
    /// into a path that died while the session sat idle: the session's own watch notices that
    /// only after [`Config::dead_after`]. `Err`: the session ended, or nothing came — the session
    /// is not ended by this (the caller decides: [`Chan::kill`]).
    pub fn probe(&self, idle: Duration, wait: Duration) -> io::Result<()> {
        let deadline = Some(Instant::now() + wait);
        let mut st = self.sh.lock();
        if let Some(d) = &st.down {
            return Err(d.err());
        }
        if st.rx_at.elapsed() < idle {
            return Ok(());
        }
        let asked = st.rx_at;
        st.ping = true;
        self.sh.wcv.notify_one();
        st.probing += 1;
        let r = loop {
            if let Some(d) = &st.down {
                break Err(d.err());
            }
            if st.rx_at != asked {
                break Ok(());
            }
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            if timed_out {
                break Err(io::Error::new(io::ErrorKind::TimedOut, "the peer does not answer"));
            }
        };
        st.probing -= 1;
        r
    }

    /// End the session in order: what is queued goes out, then a close record (`why`:
    /// [`crate::CLOSE_DISPLACED`] or 0), then the socket. Does not wait for it.
    pub fn close(&self, why: u8) {
        let mut st = self.sh.lock();
        if st.down.is_none() && st.close.is_none() {
            st.close = Some(why);
        }
        drop(st);
        self.sh.wcv.notify_all();
    }

    /// End the session now: the socket is shut, every stream fails.
    pub fn kill(&self, why: &str) {
        self.sh.down(io::ErrorKind::NotConnected, String::from(why));
    }

    pub fn stats(&self) -> Stats {
        let st = self.sh.lock();
        Stats { streams: st.mux.streams(), buffered: st.mux.buffered(), frames_in: st.mux.frames_in, frames_out: st.mux.frames_out, refused: st.mux.refused }
    }

    /// The peer's address, for a log line.
    pub fn peer(&self) -> String {
        self.sh.sock.peer_addr().map_or_else(|_| String::from("?"), |a| format!("{a}"))
    }

    /// The session ended because another gateway's session took its place at the node: wait
    /// longer before the next attempt ([`Backoff::pause`]).
    pub fn displaced(&self) -> bool {
        self.sh.lock().down.as_ref().is_some_and(|d| d.displaced)
    }
}

/// Wait on `cv` until notified or `deadline`. Returns the guard and whether the deadline passed.
fn wait_on<'a>(cv: &Condvar, st: MutexGuard<'a, St>, deadline: Option<Instant>) -> (MutexGuard<'a, St>, bool) {
    match deadline {
        None => (cv.wait(st).unwrap_or_else(|e| e.into_inner()), false),
        Some(d) => {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return (st, true);
            }
            let (st, _) = cv.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner());
            (st, false)
        }
    }
}

/// One stream of a session: reads and writes like a socket. Dropped after [`Stream::finish`], what
/// was written still goes out and the peer reads it, but nobody waits for the peer's side any
/// more (an answer left to go out; a request whose answer is not awaited, or was awaited too
/// long). Dropped without `finish`, the stream is cancelled — an exchange given up half way.
pub struct Stream {
    sh: Arc<Shared>,
    id: u32,
    service: u8,
    bulk: bool,
    finished: bool,
    eof: bool,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl Stream {
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The service the opener named ([`mux::service`]).
    pub fn service(&self) -> u8 {
        self.service
    }

    pub fn bulk(&self) -> bool {
        self.bulk
    }

    /// A `read` with nothing arriving for this long fails with `TimedOut` (the stream stays).
    pub fn set_read_timeout(&mut self, t: Option<Duration>) {
        self.read_timeout = t;
    }

    /// A `write` that the peer gives no room to for this long fails with `TimedOut`.
    pub fn set_write_timeout(&mut self, t: Option<Duration>) {
        self.write_timeout = t;
    }

    /// Why the stream is gone under this handle.
    fn gone(&self, st: &St) -> io::Error {
        match st.ended.get(&self.id).or_else(|| st.left.get(&self.id)) {
            Some(&mux::RESET_REFUSED) => io::Error::new(io::ErrorKind::ConnectionRefused, "the peer refused the stream (too many, or no such service)"),
            Some(&mux::RESET_CANCEL) => io::Error::new(io::ErrorKind::ConnectionAborted, "the peer gave the stream up"),
            Some(&mux::RESET_LINK) | None if st.down.is_some() => st.down.as_ref().map_or_else(|| io::Error::other("the session ended"), Down::err),
            Some(&code) => io::Error::new(io::ErrorKind::InvalidData, format!("the peer reset the stream (reason {code})")),
            None => io::Error::new(io::ErrorKind::NotConnected, "the stream is closed"),
        }
    }

    /// The peer is no longer there for this stream — it reset it, it let it go without waiting
    /// for an answer, or the session ended: work on an answer can stop.
    pub fn abandoned(&self) -> bool {
        let st = self.sh.lock();
        st.down.is_some() || st.ended.contains_key(&self.id) || st.left.contains_key(&self.id)
    }

    /// No more will be written: the peer reads the end of the stream after what was written. It
    /// may still answer.
    pub fn finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        let mut st = self.sh.lock();
        if st.mux.finish(self.id).is_err() {
            return Err(self.gone(&st));
        }
        self.finished = true;
        drop(st);
        self.sh.wcv.notify_one();
        Ok(())
    }

    /// End the stream both ways now, telling the peer why ([`mux::RESET_ERROR`],
    /// [`mux::RESET_REFUSED`], [`mux::RESET_CANCEL`]). What was written and not sent is dropped.
    pub fn reset(self, code: u8) {
        let mut st = self.sh.lock();
        st.mux.reset(self.id, code);
        drop(st);
        self.sh.wcv.notify_one();
    }
}

impl Read for Stream {
    /// `Ok(0)`: the peer finished its side and everything was read.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        let deadline = self.read_timeout.map(|t| Instant::now() + t);
        let mut st = self.sh.lock();
        loop {
            match st.mux.read(self.id, buf) {
                Ok(mux::Read::Bytes(n)) => {
                    // Reading returns credit: a WINDOW frame may be waiting to go out.
                    if st.mux.wants_send() {
                        self.sh.wcv.notify_one();
                    }
                    return Ok(n);
                }
                Ok(mux::Read::End) => {
                    self.eof = true;
                    if st.waiting_open > 0 {
                        self.sh.cv.notify_all();
                    }
                    return Ok(0);
                }
                Ok(mux::Read::Pending) => {}
                Err(_) => return Err(self.gone(&st)),
            }
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            if timed_out {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "nothing came on the stream in time"));
            }
        }
    }
}

impl Write for Stream {
    /// Takes what fits into the stream's buffer (one window); waits when it is full.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = self.write_timeout.map(|t| Instant::now() + t);
        let mut st = self.sh.lock();
        loop {
            match st.mux.send(self.id, buf) {
                Ok(0) => {}
                Ok(n) => {
                    drop(st);
                    self.sh.wcv.notify_one();
                    return Ok(n);
                }
                Err(mux::StreamError::Finished) => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the stream was finished")),
                Err(_) => return Err(self.gone(&st)),
            }
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            if timed_out {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the peer takes no more on the stream"));
            }
        }
    }

    /// Wait until everything written on this stream so far has been taken for the socket (up to
    /// the write timeout). A stream opened after that has its first frame on the wire behind
    /// these bytes: this is how one exchange is put in front of the next where the order matters
    /// (a setting, then the call that relies on it). Without it the opening frame of a new stream
    /// goes before bytes still queued on an older one.
    fn flush(&mut self) -> io::Result<()> {
        let deadline = self.write_timeout.map(|t| Instant::now() + t);
        let mut st = self.sh.lock();
        st.waiting_flush += 1;
        let r = loop {
            match st.mux.unsent(self.id) {
                Some(0) => break Ok(()),
                // Still to go, and the peer still takes it.
                Some(_) if st.down.is_none() && !st.left.contains_key(&self.id) => {}
                _ => break Err(self.gone(&st)),
            }
            let (back, timed_out) = wait_on(&self.sh.cv, st, deadline);
            st = back;
            if timed_out {
                break Err(io::Error::new(io::ErrorKind::TimedOut, "the peer takes no more on the stream"));
            }
        };
        st.waiting_flush -= 1;
        r
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut st = self.sh.lock();
        st.held.remove(&self.id);
        st.ended.remove(&self.id);
        st.left.remove(&self.id);
        // Finished: the rest goes out, then the peer is told nobody waits. Not finished: cancelled.
        st.mux.release(self.id);
        let waiting = st.waiting_open > 0;
        drop(st);
        self.sh.wcv.notify_one();
        if waiting {
            self.sh.cv.notify_all();
        }
    }
}

// ---------------------------------------------------------------------------- making a session

/// What [`connect`] reached.
pub enum Connected {
    /// Both ends have streams: the control channel.
    Streams {
        chan: Chan,
        /// The node's hello: its boot id, the gateway key it matched.
        info: Hello2,
        via: Via,
    },
    /// The node has no streams (an image from before them): the session as it always was, its
    /// first record still to be sent ([`crate::client::Client::over`]).
    Plain(Box<Dialled<TcpStream>>),
}

/// The gateway's side: dial ([`Dial::connect`]: `KK`, then the shared key), offering streams.
/// `open` makes a TCP connection with a read timeout for the handshake.
pub fn connect(dial: &Dial, open: impl FnMut() -> io::Result<TcpStream>, line: u8, cfg: Config) -> io::Result<Connected> {
    let d = dial.connect(open, line, FEAT_MUX)?;
    if d.info.features & FEAT_MUX == 0 {
        return Ok(Connected::Plain(Box::new(d)));
    }
    let (info, via) = (d.info, d.via);
    let chan = Chan::start(d.stream, d.session, Role::Initiator, cfg, Vec::new())?;
    Ok(Connected::Streams { chan, info, via })
}

/// The node's side of one connection: the handshake (either one, [`crate::accept`]), then the
/// initiator's first record — only a peer that holds the session keys gets a session (message 1
/// alone can be a replay). `sock` should have a read timeout: a peer that says nothing is dropped.
/// `Err`: say nothing more, drop the socket. A gateway that did not offer streams is refused here:
/// a listener for both kinds of gateway asks [`crate::accept::accept`] itself.
pub fn accept(mut sock: TcpStream, keys: &Accept, cfg: Config) -> io::Result<(Chan, Proto)> {
    let bad = |e: Error| {
        let (kind, why) = link_err(e);
        io::Error::new(kind, why)
    };
    let mut msg1 = [0u8; MSG1_LEN];
    sock.read_exact(&mut msg1)?;
    let a = crate::accept::accept(keys, &msg1, &random32()?, || true).map_err(bad)?;
    if a.features & FEAT_MUX == 0 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "the peer has no streams"));
    }
    sock.write_all(&a.msg2)?;
    let (chan, proto) = (accepted(sock, a.session, cfg)?, a.proto);
    Ok((chan, proto))
}

/// The rest of [`accept`] for a listener that did the handshake itself (and sent message 2): the
/// first record, then the session.
pub fn accepted(mut sock: TcpStream, mut sess: Session, cfg: Config) -> io::Result<Chan> {
    // The first record with the whole session in hand; the halves are split after it.
    let mut rec = RecordBuf::new();
    let mut tmp = [0u8; 4096];
    loop {
        let want = rec.want();
        if want == 0 {
            break;
        }
        let n = sock.read(&mut tmp[..want.min(4096)])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the peer closed before its first record"));
        }
        rec.push(&tmp[..n]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, link_err(e).1))?;
    }
    let body = rec.body().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "out of step"))?;
    let (kind, data) = sess.open(body).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the first record does not authenticate: a replayed handshake"))?;
    let first = Vec::from([(kind, data.to_vec())]);
    Chan::start(sock, sess, Role::Responder, cfg, first)
}

/// The pauses between attempts to connect again (§6): 0.2 s, doubling to 5 s, each ±20 % so that
/// several gateways do not knock in step; 2 s after "displaced" (another gateway holds the node:
/// two that displace each other at once would never work).
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Backoff {
        Backoff { next: Backoff::MIN }
    }
}

impl Backoff {
    pub const MIN: Duration = Duration::from_millis(200);
    pub const MAX: Duration = Duration::from_secs(5);
    pub const DISPLACED: Duration = Duration::from_secs(2);

    /// A session was made: the next failure starts from the shortest pause again.
    pub fn connected(&mut self) {
        self.next = Backoff::MIN;
    }

    /// An attempt failed, or the session ended (`displaced`: [`Chan::displaced`]). How long to
    /// wait before the next attempt. `random`: any random number (the ±20 %).
    pub fn pause(&mut self, displaced: bool, random: u32) -> Duration {
        let base = if displaced { Backoff::DISPLACED.max(self.next) } else { self.next };
        self.next = (self.next * 2).min(Backoff::MAX);
        // 80 %..120 % of the base.
        base * (800 + random % 401) / 1000
    }
}
