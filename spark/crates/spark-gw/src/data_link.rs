// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The data link to a cell system: a second connection beside the invocation link
//! ([`crate::remote`]), for the Uno Foundation data service's traffic (M1_SPEC §16, with the
//! engine's conditions) —
//!
//! - [`Frame::GuardianReq`] / [`Frame::GuardianResp`]: the gateway's `space.*` host calls to the
//!   guardian PD on the system, correlated by the wire id, many in flight ([`LinkSpace`] is the
//!   [`Space`] backend over them, the twin of [`crate::space_http::HttpSpace`]);
//! - [`Frame::Repl`]: the storage PD's copy stream to its keeper (`uno-repl-recv`) on this side:
//!   the gateway opens one TCP connection to the keeper per `conn` and copies bytes both ways,
//!   reading none of them (they are uno-repl's own authenticated records).
//!
//! Why a connection of its own: the invocation link is one synchronous stream — a frame waits for
//! the answer to the one before it — so an artifact upload of tens of MiB or a long invocation
//! would hold up every `space.op` and every ACK of the copy, and an ACK in time is what keeps the
//! node's writes going (M1_SPEC §14). Here there is one writer lock, one reader thread that
//! demultiplexes by frame, and nothing waits for anything else.
//!
//! A request or an answer over one message of the guardian's ring travels in
//! [`Frame::GuardianPart`]s, only with a system whose `Hello` says `caps=parts`
//! (docs/KV_LARGE_VALUES.md "Step 3", GAPS D1b): the request's body in pieces of
//! `DATA_PART_MAX`, and the answer's when the request says how much the gateway takes
//! (`x-uno-parts`, [`DataLink::guardian_room`]), gathered with `spark_proto::cont::Assembly` under
//! that bound. Without the word the old limit holds: a larger request is `TOO_LARGE` here.
//!
//! Address: `link:HOST:PORT` (the authenticated channel, the same key file as the invocation
//! link, `SPARK_LINK_KEY`) or `HOST:PORT` (plain TCP with the preamble: the native model, tests).
//! The link is opened on the first use and by [`DataLink::maintain`] (the front's keeper thread);
//! lost, it is opened again with a backoff, every pending request answered `UNAVAILABLE` and every
//! tunnelled keeper connection closed (the node's replicator reconnects and resumes from STATE).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::backends::{R, Space, SpaceAction, SpaceCaller};
use crate::space_http::{ANSWER_CAP, enc, guardian_answer, header_ok};
use serde_json::{Value, json};
use spark_link::duplex::{self, Rx as SecureRx, Tx as SecureTx};
use spark_proto::io::{read_frame, write_frame};
use spark_proto::cont::{Assembly, Push, pieces};
use spark_proto::{CAP_GUARDIAN, CAP_PARTS, CAP_REPL, DATA_PART_MAX, ErrCode, Frame, Outcome, PARTS_HEADER};

const CONNECT: Duration = Duration::from_secs(5);
const WRITE: Duration = Duration::from_secs(30);
/// The greeting has to come from the broker behind the channel's end within this.
const HELLO_BY: Duration = Duration::from_secs(20);
const BACKOFF_MIN: Duration = Duration::from_millis(200);
/// The longest wait between attempts at a node never reached yet (a wrong address, a machine
/// not started): there is nothing to come back.
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// The longest wait between attempts once the link has been up (GAPS D11): the node was there
/// and is coming back after a crash or a restart — its guardian takes the gateway's session the
/// moment its replay is done, so every second of backoff past that is a second of the node's data
/// unavailable (K4 [KVM]: ~9 s of 47–51 s). One attempt is one TCP connection and one handshake
/// to one node: cheap at one a second.
const RECONNECT_MAX: Duration = Duration::from_secs(1);
/// Each wait is drawn from `backoff ± backoff / JITTER` (gateways that lost the same node do
/// not knock in step).
const JITTER: u32 = 5;
/// Bytes of one `Repl` frame from the keeper's side.
const TUNNEL_CHUNK: usize = 64 << 10;
/// Bytes from the system waiting for one keeper connection's writer, at most. Past it the link's
/// reader waits [`TUNNEL_WAIT`] for room, then the keeper is taken for one that does not keep up:
/// its connection is closed (the node is told; its copy connects again) rather than the thread
/// that reads the whole link waiting for it (review 11.11; before, that thread wrote to the keeper
/// itself, up to 30 s a write).
const TUNNEL_BYTES_MAX: usize = 16 << 20;
const TUNNEL_WAIT: Duration = Duration::from_secs(2);
/// Copy connections closed here whose late segments are dropped, not taken for a new connection.
const TUNNELS_CLOSED_KEPT: usize = 256;
const _: () = assert!(TUNNEL_CHUNK <= spark_proto::DATA_SEGMENT_MAX);
/// A request body sent in parts at most: a batch (`wire::batch`, JSON with `value_b64`) of one
/// value of the largest plan's 1 MiB, in base64, with 64 KiB around it — the node's guardian
/// gathers no more (`uno_guardian_link::parts::BATCH_REQ_MAX`; a put of raw bytes is held to
/// the plan's value + 64 KiB there). Two 1 MiB values in one batch are `TOO_LARGE` here.
pub const PARTS_REQ_MAX: usize = (1usize << 20).div_ceil(3) * 4 + (64 << 10);

/// The writing half: plain TCP or the sealed channel.
enum Tx {
    Plain(TcpStream),
    Secure(SecureTx),
}

impl Tx {
    fn shutdown(&self) {
        match self {
            Tx::Plain(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Tx::Secure(t) => t.shutdown(),
        }
    }
}

impl Write for Tx {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Tx::Plain(s) => s.write(b),
            Tx::Secure(t) => t.write(b),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Tx::Plain(s) => s.flush(),
            Tx::Secure(t) => t.flush(),
        }
    }
}

enum Rx {
    Plain(TcpStream),
    Secure(SecureRx),
}

impl Read for Rx {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Rx::Plain(s) => s.read(b),
            Rx::Secure(r) => r.read(b),
        }
    }
}

/// One request waiting for its `GuardianResp`.
struct Slot {
    got: Mutex<Option<Result<(Vec<u8>, Vec<u8>), ErrCode>>>,
    cv: Condvar,
    /// The answer's body taken in parts at most (0: one message only).
    room: usize,
    /// The answer's head and its body, gathered from `GuardianPart`s.
    parts: Mutex<Option<(Vec<u8>, Assembly)>>,
}

#[derive(Clone, Debug, Default)]
pub struct DataStatus {
    pub up: bool,
    /// Successful connections so far; a change means the link was lost and is back.
    pub connects: u64,
    /// The system's `Hello` label of the current connection.
    pub system: String,
    pub caps_guardian: bool,
    pub caps_repl: bool,
    /// The system takes and sends requests and answers over one message in parts.
    pub caps_parts: bool,
    pub requests: u64,
    pub answered: u64,
    pub timeouts: u64,
    pub tunnels_open: u64,
    pub tunnels_total: u64,
    pub bytes_to_keeper: u64,
    pub bytes_from_keeper: u64,
    /// `GuardianPart`s sent (requests over one message) and taken (answers); answers in parts
    /// refused (over what was asked for, out of order).
    pub parts_sent: u64,
    pub parts_got: u64,
    pub parts_refused: u64,
}

struct Status {
    up: bool,
    connects: u64,
    system: String,
    caps_guardian: bool,
    caps_repl: bool,
    caps_parts: bool,
    next_try: Option<Instant>,
    backoff: Duration,
    logged: Option<Instant>,
    /// When the link that was up was lost (the «up» line says how long the node was away).
    down_since: Option<Instant>,
}

pub struct DataLink {
    addr: String,
    /// The link's keys (`link:`); `None`: plain TCP with the preamble.
    dial: Option<spark_link::dial::Dial>,
    /// Where the copy keeper listens (`uno-repl-recv`); `None`: `Repl` frames are closed at once.
    repl_local: Option<String>,
    writer: Arc<Mutex<Option<Tx>>>,
    /// One connection attempt at a time (two callers finding the link down connect once).
    connecting: Mutex<()>,
    generation: AtomicU64,
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, Arc<Slot>>>,
    /// Tunnelled keeper connections by `conn`.
    tunnels: Mutex<HashMap<u32, Tunnel>>,
    /// The last connections closed here this session ([`TUNNELS_CLOSED_KEPT`]).
    tunnels_closed: Mutex<VecDeque<u32>>,
    status: Mutex<Status>,
    /// Connection attempts that failed (the jitter's counter).
    attempts: AtomicU64,
    requests: AtomicU64,
    answered: AtomicU64,
    timeouts: AtomicU64,
    tunnels_total: AtomicU64,
    bytes_to_keeper: AtomicU64,
    bytes_from_keeper: AtomicU64,
    parts_sent: AtomicU64,
    parts_got: AtomicU64,
    parts_refused: AtomicU64,
}

/// One keeper connection the node's copy uses (`Repl`). Its own thread connects to the keeper and
/// writes the system's bytes to it from a bounded queue (review 11.11): the link's reader — the
/// thread that takes every answer of the link, KV and `space.*` of all apps — never waits for a
/// keeper that is slow to connect (up to 5 s) or to take bytes (up to 30 s).
struct Tunnel {
    q: Arc<TunnelQ>,
    /// The socket once connected, to shut it from here.
    sock: Arc<Mutex<Option<TcpStream>>>,
}

impl Tunnel {
    fn shut(&self) {
        self.q.close();
        if let Some(s) = self.sock.lock().unwrap().as_ref() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

/// What waits for one keeper connection's writer ([`TUNNEL_BYTES_MAX`]).
#[derive(Default)]
struct TunnelQ {
    st: Mutex<(VecDeque<Vec<u8>>, usize, bool)>,
    cv: Condvar,
}

impl TunnelQ {
    /// Queue `data`, waiting `wait` at most for room. False: no room, or closed.
    fn push(&self, data: Vec<u8>, wait: Duration) -> bool {
        let by = Instant::now() + wait;
        let mut st = self.st.lock().unwrap();
        while !st.2 && st.1 > 0 && st.1 + data.len() > TUNNEL_BYTES_MAX {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            st = self.cv.wait_timeout(st, left).unwrap().0;
        }
        if st.2 {
            return false;
        }
        st.1 += data.len();
        st.0.push_back(data);
        self.cv.notify_all();
        true
    }

    /// The next bytes for the keeper; `None`: closed.
    fn pop(&self) -> Option<Vec<u8>> {
        let mut st = self.st.lock().unwrap();
        loop {
            if st.2 {
                return None;
            }
            if let Some(d) = st.0.pop_front() {
                st.1 -= d.len();
                self.cv.notify_all();
                return Some(d);
            }
            st = self.cv.wait(st).unwrap();
        }
    }

    fn close(&self) {
        let mut st = self.st.lock().unwrap();
        st.2 = true;
        st.0.clear();
        st.1 = 0;
        self.cv.notify_all();
    }
}

impl std::fmt::Debug for DataLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataLink").field("addr", &self.addr).field("secure", &self.dial.is_some()).field("repl_local", &self.repl_local).finish()
    }
}

/// The wait after a failed attempt that waited `b`: twice as long, at most [`RECONNECT_MAX`] for
/// a node that was up (`was_up`), else [`BACKOFF_MAX`].
fn next_backoff(b: Duration, was_up: bool) -> Duration {
    (b * 2).min(if was_up { RECONNECT_MAX } else { BACKOFF_MAX })
}

/// `b` moved by up to `b / JITTER` either way, by attempt `n` and this moment (no RNG needed:
/// a spread, not a secret).
fn jittered(b: Duration, n: u64) -> Duration {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(0);
    let mut x = (n ^ (t << 20) ^ (std::process::id() as u64) << 40).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 29;
    let span = b / JITTER;
    let span_ns = span.as_nanos().max(1) as u64;
    b - span + Duration::from_nanos(x % (2 * span_ns + 1))
}

fn connect_tcp(addr: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{addr}: no address"));
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, CONNECT) {
            Ok(s) => {
                s.set_nodelay(true)?;
                s.set_write_timeout(Some(WRITE))?;
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Discard bytes until the 8-byte preamble (a TCP model sends it cleanly as the first bytes).
fn sync_preamble(s: &mut TcpStream) -> io::Result<()> {
    let p = spark_proto::PREAMBLE;
    let mut window = [0u8; 8];
    let mut filled = 0usize;
    for _ in 0..(1 << 16) {
        let mut b = [0u8; 1];
        s.read_exact(&mut b)?;
        if filled < 8 {
            window[filled] = b[0];
            filled += 1;
        } else {
            window.rotate_left(1);
            window[7] = b[0];
        }
        if filled == 8 && window == p {
            return Ok(());
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "no cell-system preamble within 64 KiB"))
}

impl DataLink {
    /// `addr`: `link:HOST:PORT` (the same keys as the invocation link: `SPARK_LINK_STATIC` with
    /// `SPARK_LINK_NODE_PUB`, and/or `SPARK_LINK_KEY` — docs/CONTROL_CHANNEL.md §3.5) or
    /// `HOST:PORT`. Nothing is connected here; see [`DataLink::maintain`].
    pub fn new(addr: &str, repl_local: Option<&str>) -> io::Result<Arc<DataLink>> {
        match addr.strip_prefix("link:") {
            Some(hp) => DataLink::with_dial(hp, Some(spark_link::dial::Dial::from_env()?.remembering(crate::remote::link_kk_seen())), repl_local),
            None => DataLink::with_dial(addr, None, repl_local),
        }
    }

    /// [`DataLink::new`] with the shared key given (`Some`: the authenticated channel, NNpsk0;
    /// `None`: plain TCP).
    pub fn with_key(addr: &str, key: Option<[u8; spark_link::KEY_LEN]>, repl_local: Option<&str>) -> io::Result<Arc<DataLink>> {
        DataLink::with_dial(addr, key.map(spark_link::dial::Dial::shared), repl_local)
    }

    /// [`DataLink::new`] with the link's keys given (`None`: plain TCP).
    pub fn with_dial(addr: &str, dial: Option<spark_link::dial::Dial>, repl_local: Option<&str>) -> io::Result<Arc<DataLink>> {
        let addr = addr.to_string();
        if addr.rsplit_once(':').is_none_or(|(h, p)| h.is_empty() || p.parse::<u16>().is_err()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("data link {addr:?}: want link:HOST:PORT or HOST:PORT")));
        }
        Ok(Arc::new(DataLink {
            addr,
            dial,
            repl_local: repl_local.map(str::to_string),
            writer: Arc::new(Mutex::new(None)),
            connecting: Mutex::new(()),
            generation: AtomicU64::new(0),
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            tunnels: Mutex::new(HashMap::new()),
            tunnels_closed: Mutex::new(VecDeque::new()),
            status: Mutex::new(Status { up: false, connects: 0, system: String::new(), caps_guardian: false, caps_repl: false, caps_parts: false, next_try: None, backoff: BACKOFF_MIN, logged: None, down_since: None }),
            attempts: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            answered: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            tunnels_total: AtomicU64::new(0),
            bytes_to_keeper: AtomicU64::new(0),
            bytes_from_keeper: AtomicU64::new(0),
            parts_sent: AtomicU64::new(0),
            parts_got: AtomicU64::new(0),
            parts_refused: AtomicU64::new(0),
        }))
    }

    pub fn status(&self) -> DataStatus {
        let st = self.status.lock().unwrap();
        DataStatus {
            up: st.up,
            connects: st.connects,
            system: st.system.clone(),
            caps_guardian: st.caps_guardian,
            caps_repl: st.caps_repl,
            caps_parts: st.caps_parts,
            requests: self.requests.load(Ordering::Relaxed),
            answered: self.answered.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
            tunnels_open: self.tunnels.lock().unwrap().len() as u64,
            tunnels_total: self.tunnels_total.load(Ordering::Relaxed),
            bytes_to_keeper: self.bytes_to_keeper.load(Ordering::Relaxed),
            bytes_from_keeper: self.bytes_from_keeper.load(Ordering::Relaxed),
            parts_sent: self.parts_sent.load(Ordering::Relaxed),
            parts_got: self.parts_got.load(Ordering::Relaxed),
            parts_refused: self.parts_refused.load(Ordering::Relaxed),
        }
    }

    /// Which connection this is: it grows by one each time the link comes up again (a node that
    /// restarted, a broker that came back).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn up(&self) -> bool {
        self.status.lock().unwrap().up
    }

    /// Keep the link: connect when down and the backoff allows. Returns whether it is up.
    pub fn maintain(self: &Arc<Self>) -> bool {
        self.ensure_up()
    }

    fn log(&self, what: &str) {
        eprintln!("[spark-gw] data link {}: {what}", self.addr);
    }

    fn ensure_up(self: &Arc<Self>) -> bool {
        if self.status.lock().unwrap().up {
            return true;
        }
        let _one = self.connecting.lock().unwrap();
        {
            let st = self.status.lock().unwrap();
            if st.up {
                return true;
            }
            if st.next_try.is_some_and(|t| Instant::now() < t) {
                return false;
            }
        }
        match self.connect() {
            Ok(()) => true,
            Err(e) => {
                let mut st = self.status.lock().unwrap();
                st.next_try = Some(Instant::now() + jittered(st.backoff, self.attempts.fetch_add(1, Ordering::Relaxed)));
                st.backoff = next_backoff(st.backoff, st.connects > 0);
                if st.logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                    st.logged = Some(Instant::now());
                    drop(st);
                    self.log(&format!("not connected: {e}"));
                }
                false
            }
        }
    }

    /// One connection attempt: TCP, the preamble or the handshake, the `Hello`; then the reader.
    fn connect(self: &Arc<Self>) -> io::Result<()> {
        let (tx, mut rx) = match &self.dial {
            Some(dial) => {
                // One connection per handshake tried (KK, then the shared key): a node that does
                // not know a handshake closes without a byte.
                let open = || {
                    let s = connect_tcp(&self.addr)?;
                    s.set_read_timeout(Some(CONNECT))?;
                    Ok(s)
                };
                let d = dial.connect(open, spark_link::kk::LINE_DATA, 0)?;
                // Every session over the shared key is said (spark_link::dial, the fallback).
                if let Some(warning) = dial.warning(d.via) {
                    self.log(&warning);
                }
                let (tx, mut rx) = duplex::over(d.stream, d.session)?;
                rx.set_read_timeout(Some(spark_link::client::PING_AFTER))?;
                rx.dead_after = Some(spark_link::client::DEAD_AFTER);
                rx.answer_by = Some(Instant::now() + HELLO_BY);
                // The reader pings on an idle read, through the writer slot.
                let w = Arc::downgrade(&self.writer);
                let mut seq = 0u64;
                rx.on_idle = Some(Box::new(move || {
                    seq += 1;
                    if let Some(w) = w.upgrade() {
                        if let Some(Tx::Secure(t)) = &mut *w.lock().unwrap() {
                            return t.ping(seq);
                        }
                    }
                    Ok(())
                }));
                (Tx::Secure(tx), Rx::Secure(rx))
            }
            None => {
                let mut s = connect_tcp(&self.addr)?;
                s.set_read_timeout(Some(HELLO_BY))?;
                sync_preamble(&mut s)?;
                (Tx::Plain(s.try_clone()?), Rx::Plain(s))
            }
        };
        let (system, _) = match read_frame(&mut rx)? {
            (_, Frame::Hello { system, max_cells }) => (String::from_utf8_lossy(&system).into_owned(), max_cells),
            (_, f) => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("expected Hello, got {f:?}"))),
        };
        match &mut rx {
            Rx::Plain(s) => s.set_read_timeout(None)?,
            Rx::Secure(r) => r.answer_by = None,
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        *self.writer.lock().unwrap() = Some(tx);
        let away = {
            let mut st = self.status.lock().unwrap();
            st.up = true;
            st.connects += 1;
            st.caps_guardian = spark_proto::has_cap(&system, CAP_GUARDIAN);
            st.caps_repl = spark_proto::has_cap(&system, CAP_REPL);
            st.caps_parts = spark_proto::has_cap(&system, CAP_PARTS);
            st.system = system.clone();
            st.backoff = BACKOFF_MIN;
            st.next_try = None;
            st.down_since.take()
        };
        let away = match away {
            Some(t) => format!("; back after {:.1} s down", t.elapsed().as_secs_f64()),
            None => String::new(),
        };
        self.log(&format!("up ({system}; guardian {}, repl {}{away})", if spark_proto::has_cap(&system, CAP_GUARDIAN) { "yes" } else { "no" }, if spark_proto::has_cap(&system, CAP_REPL) { "yes" } else { "no" }));
        let me = self.clone();
        std::thread::Builder::new().name("spark-gw-data-link".into()).spawn(move || me.reader(rx, generation))?;
        Ok(())
    }

    fn reader(self: Arc<Self>, mut rx: Rx, generation: u64) {
        loop {
            match read_frame(&mut rx) {
                Ok((id, f)) => self.on_frame(id, f, generation),
                Err(e) => {
                    self.lost(generation, &e);
                    return;
                }
            }
        }
    }

    /// The connection of `generation` is gone: nobody waits for it any more.
    fn lost(&self, generation: u64, e: &io::Error) {
        if self.generation.load(Ordering::SeqCst) != generation {
            return;
        }
        if let Some(tx) = self.writer.lock().unwrap().take() {
            tx.shutdown();
        }
        let was_up = {
            let mut st = self.status.lock().unwrap();
            let was = st.up;
            st.up = false;
            st.next_try = Some(Instant::now() + BACKOFF_MIN);
            if was {
                st.down_since = Some(Instant::now());
            }
            was
        };
        let pending: Vec<Arc<Slot>> = self.pending.lock().unwrap().drain().map(|(_, s)| s).collect();
        for slot in &pending {
            *slot.got.lock().unwrap() = Some(Err(ErrCode::Unavailable));
            slot.cv.notify_all();
        }
        let tunnels: Vec<Tunnel> = self.tunnels.lock().unwrap().drain().map(|(_, s)| s).collect();
        for t in &tunnels {
            t.shut();
        }
        self.tunnels_closed.lock().unwrap().clear();
        if was_up {
            self.log(&format!("lost: {e} ({} requests answered UNAVAILABLE, {} keeper connections closed)", pending.len(), tunnels.len()));
        }
    }

    /// Write one frame; a failed write is the link lost.
    fn send(&self, id: u64, frame: &Frame, generation: u64) -> io::Result<()> {
        let r = {
            let mut w = self.writer.lock().unwrap();
            match &mut *w {
                Some(tx) => write_frame(tx, id, frame),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "the data link is down")),
            }
        };
        if let Err(e) = &r {
            if e.kind() != io::ErrorKind::NotConnected {
                self.lost(generation, e);
            }
        }
        r
    }

    fn on_frame(self: &Arc<Self>, id: u64, f: Frame, generation: u64) {
        match f {
            Frame::GuardianResp { head, body } => self.answer(id, Ok((head, body))),
            Frame::GuardianPart { head, total, offset, data } => self.on_part(id, head, total, offset, &data),
            // The broker's own answer: no guardian PD, or none ready.
            Frame::Done { outcome, .. } => self.answer(id, Err(if outcome == Outcome::WallLimit { ErrCode::Timeout } else { ErrCode::Unavailable })),
            Frame::Repl { conn, data } => self.on_repl(conn, data, generation),
            _ => {}
        }
    }

    fn answer(&self, id: u64, r: Result<(Vec<u8>, Vec<u8>), ErrCode>) {
        if let Some(slot) = self.pending.lock().unwrap().remove(&id) {
            self.answered.fetch_add(1, Ordering::Relaxed);
            *slot.got.lock().unwrap() = Some(r);
            slot.cv.notify_all();
        }
    }

    /// A part of an answer: gathered in its request's slot under the bound the request gave
    /// (`room`); whole — the answer; out of order, over the bound, unasked — `UNAVAILABLE`.
    fn on_part(&self, id: u64, head: Vec<u8>, total: u64, offset: u64, data: &[u8]) {
        let Some(slot) = self.pending.lock().unwrap().get(&id).cloned() else { return };
        self.parts_got.fetch_add(1, Ordering::Relaxed);
        let (total, offset) = (usize::try_from(total).unwrap_or(usize::MAX), usize::try_from(offset).unwrap_or(usize::MAX));
        let push = {
            let mut p = slot.parts.lock().unwrap();
            if offset == 0 {
                *p = Some((head, Assembly::new(slot.room)));
            }
            match p.as_mut() {
                // The bound is the caller's, set before a byte is kept (`room` 0: none asked).
                Some((_, a)) if slot.room > 0 => match a.push(total, offset, data) {
                    Push::More => None,
                    Push::Whole(body) => Some(Ok((p.take().expect("open").0, body))),
                    Push::Dropped | Push::Refused(_) => {
                        *p = None;
                        Some(Err(ErrCode::Unavailable))
                    }
                },
                _ => {
                    *p = None;
                    Some(Err(ErrCode::Unavailable))
                }
            }
        };
        match push {
            None => {}
            Some(Ok(answer)) => self.answer(id, Ok(answer)),
            Some(Err(e)) => {
                self.parts_refused.fetch_add(1, Ordering::Relaxed);
                self.log("an answer in parts was out of order or over what was asked for: UNAVAILABLE");
                self.answer(id, Err(e));
            }
        }
    }

    /// One request to the guardian PD: `head` and `body` as [`Frame::GuardianReq`] says; the
    /// answer's head and body. `Timeout`: nothing came in `timeout`; `Unavailable`: the link is
    /// down, or the system has no guardian. The answer comes in one message;
    /// [`DataLink::guardian_room`] takes a larger one.
    pub fn guardian(self: &Arc<Self>, head: Vec<u8>, body: Vec<u8>, timeout: Duration) -> Result<(Vec<u8>, Vec<u8>), ErrCode> {
        self.guardian_room(head, body, timeout, 0)
    }

    /// [`DataLink::guardian`] whose answer body may be up to `room` bytes: with a system that says
    /// `caps=parts`, the request tells the guardian so (`x-uno-parts`) and an answer over one
    /// message comes in parts, gathered here under that bound. A request over one message goes in
    /// parts too (a body up to [`PARTS_REQ_MAX`]); without `caps=parts` it is `TOO_LARGE`.
    pub fn guardian_room(self: &Arc<Self>, mut head: Vec<u8>, body: Vec<u8>, timeout: Duration, room: usize) -> Result<(Vec<u8>, Vec<u8>), ErrCode> {
        if !self.ensure_up() {
            return Err(ErrCode::Unavailable);
        }
        let parts = {
            let st = self.status.lock().unwrap();
            if !st.caps_guardian {
                return Err(ErrCode::Unavailable);
            }
            st.caps_parts
        };
        self.requests.fetch_add(1, Ordering::Relaxed);
        let room = if parts { room } else { 0 };
        if room > 0 {
            head = with_header(&head, PARTS_HEADER, &room.to_string()).ok_or(ErrCode::BadArg)?;
        }
        let frame = Frame::GuardianReq { head, body };
        // One message of the guardian's ring on seL4: a larger request would be refused there
        // (`Done { Unavailable }`), so without parts it is refused here with the right error,
        // before it travels.
        let whole = spark_proto::encode(0, &frame).len() <= spark_proto::DATA_FRAME_MAX;
        let Frame::GuardianReq { head, body } = &frame else { unreachable!() };
        if !whole && (!parts || body.len() > PARTS_REQ_MAX || head.len() > spark_proto::DATA_FRAME_MAX - DATA_PART_MAX - 64) {
            return Err(ErrCode::TooLarge);
        }
        let generation = self.generation.load(Ordering::SeqCst);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(Slot { got: Mutex::new(None), cv: Condvar::new(), room, parts: Mutex::new(None) });
        self.pending.lock().unwrap().insert(id, slot.clone());
        let sent = if whole {
            self.send(id, &frame, generation)
        } else {
            // In parts: the head on the first, the body in pieces; other frames may go between
            // them (the guardian gathers by id).
            let total = body.len() as u64;
            pieces(body.len(), DATA_PART_MAX).try_for_each(|(at, n)| {
                let part = Frame::GuardianPart { head: if at == 0 { head.clone() } else { Vec::new() }, total, offset: at as u64, data: body[at..at + n].to_vec() };
                self.parts_sent.fetch_add(1, Ordering::Relaxed);
                self.send(id, &part, generation)
            })
        };
        drop(frame);
        if sent.is_err() {
            self.pending.lock().unwrap().remove(&id);
            return Err(ErrCode::Unavailable);
        }
        let deadline = Instant::now() + timeout;
        let mut got = slot.got.lock().unwrap();
        loop {
            if let Some(r) = got.take() {
                return r;
            }
            let now = Instant::now();
            if now >= deadline {
                drop(got);
                // A late answer finds nobody.
                if self.pending.lock().unwrap().remove(&id).is_some() {
                    self.timeouts.fetch_add(1, Ordering::Relaxed);
                    return Err(ErrCode::Timeout);
                }
                // Answered between the check and the removal.
                let mut got = slot.got.lock().unwrap();
                return got.take().unwrap_or(Err(ErrCode::Timeout));
            }
            got = slot.cv.wait_timeout(got, deadline - now).unwrap().0;
        }
    }

    /// A `Repl` segment from the system: bytes for the keeper's connection `conn` (opened on
    /// first sight), or its close when `data` is empty.
    fn on_repl(self: &Arc<Self>, conn: u32, data: Vec<u8>, generation: u64) {
        if data.is_empty() {
            if let Some(t) = self.tunnels.lock().unwrap().remove(&conn) {
                t.shut();
            }
            return;
        }
        let q = {
            let mut tunnels = self.tunnels.lock().unwrap();
            match (tunnels.get(&conn), self.repl_local.clone()) {
                (Some(t), _) => Some(t.q.clone()),
                // closed here, the node not told yet: its late bytes are not a new connection
                (None, _) if self.tunnels_closed.lock().unwrap().contains(&conn) => return,
                (None, Some(addr)) => {
                    let q: Arc<TunnelQ> = Arc::default();
                    let sock: Arc<Mutex<Option<TcpStream>>> = Arc::default();
                    let (me, wq, slot) = (self.clone(), q.clone(), sock.clone());
                    match std::thread::Builder::new().name(format!("spark-gw-repl-{conn}")).spawn(move || me.tunnel_writer(conn, addr, wq, slot, generation)) {
                        Ok(_) => {
                            tunnels.insert(conn, Tunnel { q: q.clone(), sock });
                            self.tunnels_total.fetch_add(1, Ordering::Relaxed);
                            Some(q)
                        }
                        Err(_) => None,
                    }
                }
                (None, None) => None,
            }
        };
        let n = data.len() as u64;
        match q {
            Some(q) if q.push(data, TUNNEL_WAIT) => {
                self.bytes_to_keeper.fetch_add(n, Ordering::Relaxed);
            }
            Some(_) => {
                if self.tunnels.lock().unwrap().contains_key(&conn) {
                    self.log(&format!(
                        "keeper {}: {} MiB wait for it for {} s; the node's copy connection {conn} is closed",
                        self.repl_local.as_deref().unwrap_or(""),
                        TUNNEL_BYTES_MAX >> 20,
                        TUNNEL_WAIT.as_secs()
                    ));
                }
                self.close_tunnel(conn, generation);
            }
            None => {
                let _ = self.send(0, &Frame::Repl { conn, data: Vec::new() }, generation);
            }
        }
    }

    /// One keeper connection's thread: connect, start its reader, then write what the system sends
    /// to it as it comes, until the tunnel is closed (its queue's sender dropped) or a write fails.
    fn tunnel_writer(self: Arc<Self>, conn: u32, addr: String, q: Arc<TunnelQ>, slot: Arc<Mutex<Option<TcpStream>>>, generation: u64) {
        let mut s = match connect_tcp(&addr) {
            Ok(s) => s,
            Err(e) => {
                self.log(&format!("keeper {addr}: {e}; the node's copy connection {conn} is refused"));
                self.close_tunnel(conn, generation);
                return;
            }
        };
        let (Ok(from_keeper), Ok(shut)) = (s.try_clone(), s.try_clone()) else {
            self.close_tunnel(conn, generation);
            return;
        };
        {
            // closed meanwhile (the node's close, the link lost): nothing to start
            let tunnels = self.tunnels.lock().unwrap();
            if !tunnels.get(&conn).is_some_and(|t| Arc::ptr_eq(&t.sock, &slot)) {
                let _ = s.shutdown(Shutdown::Both);
                return;
            }
            *slot.lock().unwrap() = Some(shut);
        }
        let me = self.clone();
        if std::thread::Builder::new().name(format!("spark-gw-repl-in-{conn}")).spawn(move || me.tunnel_reader(conn, from_keeper, generation)).is_err() {
            self.close_tunnel(conn, generation);
            return;
        }
        while let Some(data) = q.pop() {
            if s.write_all(&data).is_err() {
                self.close_tunnel(conn, generation);
                return;
            }
        }
        let _ = s.shutdown(Shutdown::Both);
    }

    fn close_tunnel(&self, conn: u32, generation: u64) {
        let gone = self.tunnels.lock().unwrap().remove(&conn);
        if let Some(t) = gone {
            t.shut();
            let mut closed = self.tunnels_closed.lock().unwrap();
            if closed.len() >= TUNNELS_CLOSED_KEPT {
                closed.pop_front();
            }
            closed.push_back(conn);
            drop(closed);
            let _ = self.send(0, &Frame::Repl { conn, data: Vec::new() }, generation);
        }
    }

    /// The keeper's bytes for connection `conn`, as `Repl` frames to the system; its end closes
    /// the tunnel on both sides.
    fn tunnel_reader(self: Arc<Self>, conn: u32, mut from_keeper: TcpStream, generation: u64) {
        let mut buf = vec![0u8; TUNNEL_CHUNK];
        loop {
            match from_keeper.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    self.bytes_from_keeper.fetch_add(n as u64, Ordering::Relaxed);
                    if self.send(0, &Frame::Repl { conn, data: buf[..n].to_vec() }, generation).is_err() {
                        break;
                    }
                }
            }
        }
        self.close_tunnel(conn, generation);
    }
}

/// `space.*` over the data link: the same request line and vouching headers as
/// [`crate::space_http::HttpSpace`] sends, inside a [`Frame::GuardianReq`]; no `Authorization` —
/// the link is the gateway's credential.
pub struct LinkSpace {
    link: Arc<DataLink>,
    /// Deadline of one call, however long the invocation still has.
    request: Duration,
    t0: Instant,
    logged_ms: AtomicU64,
}

impl std::fmt::Debug for LinkSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSpace").field("link", &self.link).finish()
    }
}

impl LinkSpace {
    pub fn new(link: Arc<DataLink>, request: Duration) -> LinkSpace {
        LinkSpace { link, request, t0: Instant::now(), logged_ms: AtomicU64::new(0) }
    }

    fn down(&self, why: String) -> ErrCode {
        let now = self.t0.elapsed().as_millis() as u64;
        let last = self.logged_ms.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 10_000) && self.logged_ms.compare_exchange(last, now.max(1), Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            eprintln!("[spark-gw] Guardian unavailable for space calls over the data link: {why}");
        }
        ErrCode::Unavailable
    }
}

impl Space for LinkSpace {
    fn call(&self, who: &SpaceCaller<'_>, space: &str, action: SpaceAction, req: &[u8], timeout: Duration) -> R<Vec<u8>> {
        if !header_ok(who.app) || !header_ok(who.invocation) || !header_ok(who.ceiling) || who.ticket.is_some_and(|t| !header_ok(t)) {
            return Err(ErrCode::BadArg);
        }
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let mut headers = vec![
            ("x-uno-account".to_string(), who.account.to_string()),
            ("x-uno-app".to_string(), who.app.to_string()),
            ("x-uno-invocation".to_string(), who.invocation.to_string()),
            ("x-uno-ceiling".to_string(), who.ceiling.to_string()),
            // The node has no wall clock of its own (DATA_LINK.md §5.2 (4)): it learns it here.
            ("x-uno-now".to_string(), now_ms.to_string()),
        ];
        if let Some(t) = who.ticket {
            headers.push(("x-uno-ticket".into(), t.to_string()));
        }
        let method = match action {
            SpaceAction::Head => "GET",
            _ => {
                headers.push(("content-type".into(), "application/json".into()));
                "POST"
            }
        };
        let head = json!({ "method": method, "path": format!("/internal/space/{}/{}", enc(space), action.path()), "query": "", "headers": headers }).to_string().into_bytes();
        let body = if action == SpaceAction::Head { Vec::new() } else { req.to_vec() };
        let deadline = timeout.min(self.request).max(Duration::from_millis(1));
        let (rhead, rbody) = match self.link.guardian(head, body, deadline) {
            Ok(x) => x,
            Err(ErrCode::Timeout) => return Err(ErrCode::Timeout),
            Err(e) => return Err(self.down(format!("{e:?} ({})", action.path()))),
        };
        let status = serde_json::from_slice::<Value>(&rhead).ok().and_then(|v| v["status"].as_u64()).unwrap_or(0) as u16;
        if rbody.len() > ANSWER_CAP {
            return Err(self.down(format!("status {status}: the answer is over {ANSWER_CAP} bytes")));
        }
        guardian_answer(status, rbody).map_err(|()| self.down(format!("status {status} ({})", action.path())))
    }
}

/// `head` (a `GuardianReq` head, JSON) with one more header; `None`: not a head.
fn with_header(head: &[u8], name: &str, value: &str) -> Option<Vec<u8>> {
    let mut h: Value = serde_json::from_slice(head).ok()?;
    h.get_mut("headers")?.as_array_mut()?.push(json!([name, value]));
    Some(h.to_string().into_bytes())
}

/// Builds a [`Frame::GuardianResp`] head.
pub fn resp_head(status: u16, headers: &[(String, String)]) -> Vec<u8> {
    json!({ "status": status, "headers": headers }).to_string().into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A system of one connection: Hello with the caps, then every GuardianReq answered by `f`.
    fn system(caps: &str, f: impl Fn(u64, Vec<u8>, Vec<u8>) -> Option<(u64, Frame)> + Send + 'static) -> (String, std::thread::JoinHandle<Vec<Frame>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let caps = caps.to_string();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: format!("test system; {caps}").into_bytes(), max_cells: 1 }).unwrap();
            let mut seen = Vec::new();
            while let Ok((id, fr)) = read_frame(&mut s) {
                seen.push(fr.clone());
                if let Frame::GuardianReq { head, body } = fr {
                    if let Some((id, reply)) = f(id, head, body) {
                        write_frame(&mut s, id, &reply).unwrap();
                    }
                }
            }
            seen
        });
        (addr, h)
    }

    #[test]
    fn requests_are_correlated_by_id_and_a_late_one_times_out() {
        let (addr, sys) = system(CAP_GUARDIAN, |id, head, body| {
            let h: Value = serde_json::from_slice(&head).unwrap();
            if body == b"slow" {
                return None; // never answered
            }
            Some((id, Frame::GuardianResp { head: resp_head(200, &[]), body: format!("{}:{}", h["path"].as_str().unwrap(), String::from_utf8_lossy(&body)).into_bytes() }))
        });
        let link = DataLink::new(&addr, None).unwrap();
        assert!(!link.up());
        let t = Instant::now();
        let slow = {
            let l = link.clone();
            std::thread::spawn(move || l.guardian(br#"{"path":"/x"}"#.to_vec(), b"slow".to_vec(), Duration::from_millis(400)))
        };
        let (h, b) = link.guardian(br#"{"path":"/a"}"#.to_vec(), b"1".to_vec(), Duration::from_secs(5)).unwrap();
        assert_eq!((h, b), (resp_head(200, &[]), b"/a:1".to_vec()));
        assert!(link.up());
        assert_eq!(slow.join().unwrap(), Err(ErrCode::Timeout));
        assert!(t.elapsed() < Duration::from_secs(3));
        let st = link.status();
        assert_eq!((st.connects, st.requests, st.answered, st.timeouts, st.caps_guardian, st.caps_repl), (1, 2, 1, 1, true, false));
        drop(link);
        // Dropping the link does not close the socket (the reader thread holds it) — the test
        // system ends when the process does; here we just check it saw both requests.
        drop(sys);
    }

    #[test]
    fn space_calls_travel_as_guardian_requests_with_the_vouching_headers() {
        let (addr, _sys) = system(CAP_GUARDIAN, |id, head, body| {
            let h: Value = serde_json::from_slice(&head).unwrap();
            let hdr = |n: &str| h["headers"].as_array().unwrap().iter().find(|p| p[0] == n).map(|p| p[1].as_str().unwrap().to_string());
            assert!(hdr("authorization").is_none());
            let reply = match h["path"].as_str().unwrap() {
                "/internal/space/bank:main/head" => {
                    assert_eq!(h["method"], "GET");
                    assert!(body.is_empty());
                    (200, json!({"pos": 7, "account": hdr("x-uno-account"), "ticket": hdr("x-uno-ticket")}).to_string())
                }
                "/internal/space/bank:main/op" => {
                    assert_eq!(hdr("content-type").as_deref(), Some("application/json"));
                    (422, json!({"error": "invariant_failed", "message": "balance"}).to_string())
                }
                "/internal/space/a%2Fb/query" => (500, "boom".into()),
                p => panic!("{p}"),
            };
            Some((id, Frame::GuardianResp { head: resp_head(reply.0, &[("content-type".into(), "application/json".into())]), body: reply.1.into_bytes() }))
        });
        let link = DataLink::new(&addr, None).unwrap();
        let space = LinkSpace::new(link, Duration::from_secs(3));
        let who = SpaceCaller { account: 7, app: "wallet", invocation: "inv-1", ceiling: "read:bank:main", ticket: Some("Eq.ticket") };
        let v: Value = serde_json::from_slice(&space.call(&who, "bank:main", SpaceAction::Head, b"", Duration::from_secs(1)).unwrap()).unwrap();
        assert_eq!(v, json!({"pos": 7, "account": "7", "ticket": "Eq.ticket"}));
        let v: Value = serde_json::from_slice(&space.call(&who, "bank:main", SpaceAction::Op, b"{}", Duration::from_secs(1)).unwrap()).unwrap();
        assert_eq!(v, json!({"error": "invariant_failed", "message": "balance", "status": 422}));
        assert_eq!(space.call(&who, "a/b", SpaceAction::Query, b"{}", Duration::from_secs(1)), Err(ErrCode::Unavailable));
        let bad = SpaceCaller { ticket: Some("x\r\n"), ..who };
        assert_eq!(space.call(&bad, "bank:main", SpaceAction::Head, b"", Duration::from_secs(1)), Err(ErrCode::BadArg));
    }

    #[test]
    fn without_the_guardian_cap_or_a_system_calls_are_unavailable() {
        let (addr, _sys) = system("caps=offer", |_, _, _| None);
        let link = DataLink::new(&addr, None).unwrap();
        assert_eq!(link.guardian(b"{}".to_vec(), vec![], Duration::from_secs(1)), Err(ErrCode::Unavailable));
        assert!(link.up(), "connected, but the system has no guardian");
        let none = DataLink::new("127.0.0.1:1", None).unwrap();
        let t = Instant::now();
        assert_eq!(none.guardian(b"{}".to_vec(), vec![], Duration::from_secs(1)), Err(ErrCode::Unavailable));
        assert!(t.elapsed() < Duration::from_secs(2));
        assert!(!none.maintain());
        assert!(DataLink::new("nohost", None).is_err());
    }

    /// Review 11.11: a keeper that takes no bytes holds up only its own copy connection. The thread
    /// that reads the link used to write to the keeper itself (up to 30 s a write): every KV and
    /// `space.*` answer waited behind it. Now the connection's queue fills, it is closed (the node
    /// is told), and the answers behind go on after `TUNNEL_WAIT` at most.
    ///
    /// The queue fills only past what the sockets hold too: the keeper's receive buffer and the
    /// gateway's send buffer (Linux's autotuning: up to 6 + 4 MiB on loopback, `tcp_rmem`,
    /// `tcp_wmem`). 20 MiB fit in 16 MiB of queue and those (12.11: the test failed from its first
    /// commit on such hosts, the tunnel still open after the answer). The system sends the queue and
    /// `SOCKETS_MAX` more.
    #[test]
    fn a_keeper_that_takes_nothing_holds_up_no_answer_of_the_link() {
        const SOCKETS_MAX: usize = 32 << 20;
        // The "keeper": takes the connection, never reads it.
        let kl = TcpListener::bind("127.0.0.1:0").unwrap();
        let kaddr = kl.local_addr().unwrap().to_string();
        let held = Arc::new(Mutex::new(Vec::new()));
        let h2 = held.clone();
        std::thread::spawn(move || {
            for s in kl.incoming() {
                h2.lock().unwrap().push(s.unwrap());
            }
        });
        // The "system": on a request, copy bytes for the keeper first — more than the queue and
        // the sockets hold — then the answer.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let sys = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: format!("sys; {CAP_GUARDIAN} {CAP_REPL}").into_bytes(), max_cells: 1 }).unwrap();
            let mut closed = false;
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut r = s.try_clone().unwrap();
            let (id, f) = read_frame(&mut r).unwrap();
            assert!(matches!(f, Frame::GuardianReq { .. }), "{f:?}");
            let seg = vec![7u8; TUNNEL_CHUNK];
            for _ in 0..(TUNNEL_BYTES_MAX + SOCKETS_MAX).div_ceil(TUNNEL_CHUNK) {
                write_frame(&mut s, 0, &Frame::Repl { conn: 1, data: seg.clone() }).unwrap();
            }
            write_frame(&mut s, id, &Frame::GuardianResp { head: resp_head(200, &[]), body: b"ok".to_vec() }).unwrap();
            while !closed {
                match read_frame(&mut r) {
                    Ok((_, Frame::Repl { conn: 1, data })) if data.is_empty() => closed = true,
                    Ok(_) => {}
                    Err(e) => panic!("no close of the copy connection: {e}"),
                }
            }
            // held until the gateway is done with it (a close with bytes unread resets the link)
            let _ = read_frame(&mut r);
            closed
        });
        let link = DataLink::new(&addr, Some(&kaddr)).unwrap();
        let t = Instant::now();
        let (_, body) = link.guardian(br#"{"path":"/a"}"#.to_vec(), vec![], Duration::from_secs(20)).unwrap();
        assert_eq!(body, b"ok");
        // held up by the one wait for room in the stuck queue, and the moving of the bytes
        assert!(t.elapsed() < TUNNEL_WAIT + Duration::from_secs(8), "{:?}", t.elapsed());
        assert_eq!(link.status().tunnels_open, 0, "closed before the answer that came behind its bytes");
        assert_eq!(link.status().tunnels_total, 1, "its late bytes are not a new connection");
        drop(link);
        assert!(sys.join().unwrap(), "the node is told its copy connection is closed");
    }

    #[test]
    fn repl_segments_are_tunnelled_to_the_keeper_and_back() {
        // The "keeper": echoes upper-cased, then closes after seeing "bye".
        let kl = TcpListener::bind("127.0.0.1:0").unwrap();
        let kaddr = kl.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for s in kl.incoming() {
                let mut s = s.unwrap();
                std::thread::spawn(move || {
                    let mut b = [0u8; 1024];
                    loop {
                        let n = match s.read(&mut b) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        let up: Vec<u8> = b[..n].iter().map(u8::to_ascii_uppercase).collect();
                        s.write_all(&up).unwrap();
                        if b[..n].ends_with(b"bye") {
                            return;
                        }
                    }
                });
            }
        });
        // The "system": sends two conns' worth of bytes, collects what comes back.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let sys = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: format!("sys; {CAP_REPL}").into_bytes(), max_cells: 1 }).unwrap();
            write_frame(&mut s, 0, &Frame::Repl { conn: 1, data: b"hello".to_vec() }).unwrap();
            write_frame(&mut s, 0, &Frame::Repl { conn: 2, data: b"second".to_vec() }).unwrap();
            write_frame(&mut s, 0, &Frame::Repl { conn: 1, data: b"bye".to_vec() }).unwrap();
            let mut got: Vec<(u32, Vec<u8>)> = Vec::new();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            // conn 1: HELLO, BYE, close (empty); conn 2: SECOND.
            while got.iter().filter(|(c, d)| *c == 1 && d.is_empty()).count() == 0 || got.iter().filter(|(c, _)| *c == 2).count() < 1 {
                match read_frame(&mut s) {
                    Ok((_, Frame::Repl { conn, data })) => got.push((conn, data)),
                    other => panic!("{other:?} after {got:?}"),
                }
            }
            got
        });
        let link = DataLink::new(&addr, Some(&kaddr)).unwrap();
        assert!(link.maintain());
        let got = sys.join().unwrap();
        let of = |c: u32| -> Vec<u8> { got.iter().filter(|(k, _)| *k == c).flat_map(|(_, d)| d.clone()).collect() };
        assert_eq!(String::from_utf8(of(1)).unwrap(), "HELLOBYE");
        assert_eq!(String::from_utf8(of(2)).unwrap(), "SECOND");
        assert!(got.contains(&(1, vec![])), "{got:?}");
        let st = link.status();
        assert_eq!((st.tunnels_total, st.bytes_to_keeper, st.bytes_from_keeper, st.caps_repl), (2, 14, 14, true));
    }

    #[test]
    fn over_the_authenticated_channel_the_same_frames_travel_and_a_wrong_key_gets_nothing() {
        let key = [0x42u8; spark_link::KEY_LEN];
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let s = s.unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                // A peer without the key: the handshake fails and the socket is dropped silently.
                let Ok((tx, mut rx)) = duplex::accept(s, &key, b"bootid01........") else { continue };
                let tx = Arc::new(Mutex::new(tx));
                let t2 = tx.clone();
                rx.on_ping = Some(Box::new(move |echo| t2.lock().unwrap().pong(echo)));
                write_frame(&mut *tx.lock().unwrap(), 0, &Frame::Hello { system: format!("secure sys; {CAP_GUARDIAN}").into_bytes(), max_cells: 1 }).unwrap();
                std::thread::spawn(move || {
                    while let Ok((id, f)) = read_frame(&mut rx) {
                        if let Frame::GuardianReq { body, .. } = f {
                            write_frame(&mut *tx.lock().unwrap(), id, &Frame::GuardianResp { head: resp_head(200, &[]), body }).unwrap();
                        }
                    }
                });
            }
        });
        let wrong = DataLink::with_key(&addr, Some([1u8; spark_link::KEY_LEN]), None).unwrap();
        let t = Instant::now();
        assert_eq!(wrong.guardian(b"{}".to_vec(), b"x".to_vec(), Duration::from_secs(1)), Err(ErrCode::Unavailable));
        assert!(!wrong.up());
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        let link = DataLink::with_key(&addr, Some(key), None).unwrap();
        // 300 KiB: many records of the channel in one frame, and back.
        let big = vec![0x5au8; 300 << 10];
        assert_eq!(link.guardian(b"{}".to_vec(), big.clone(), Duration::from_secs(5)).unwrap().1, big);
        let st = link.status();
        assert!(st.up && st.caps_guardian && st.system.starts_with("secure sys"), "{st:?}");
    }

    /// A system whose data line takes both handshakes, as a node with the control channel's keys
    /// in its image does (docs/CONTROL_CHANNEL.md §3.4). Reports which handshake each session used.
    fn system_with_keys(line: u8, node: [u8; 32], gateways: Vec<[u8; 32]>, shared: Option<[u8; spark_link::KEY_LEN]>) -> (String, std::sync::mpsc::Receiver<spark_link::accept::Proto>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (said, protos) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let node = spark_link::kk::StaticKey::from_secret(node);
            for s in l.incoming() {
                let s = s.unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let cfg = spark_link::accept::Accept { kk: Some((&node, &gateways)), psk: shared.as_ref(), line, features: 0, boot_id: *b"bootid01" };
                // Not our keys, or not this line: nothing is said, the socket is dropped.
                let Ok((tx, mut rx, proto)) = duplex::accept_any(s, &cfg) else { continue };
                let tx = Arc::new(Mutex::new(tx));
                let t2 = tx.clone();
                rx.on_ping = Some(Box::new(move |echo| t2.lock().unwrap().pong(echo)));
                write_frame(&mut *tx.lock().unwrap(), 0, &Frame::Hello { system: format!("keyed sys; {CAP_GUARDIAN}").into_bytes(), max_cells: 1 }).unwrap();
                let said = said.clone();
                std::thread::spawn(move || {
                    let mut first = true;
                    while let Ok((id, f)) = read_frame(&mut rx) {
                        // A frame was read: the initiator holds the session keys.
                        if std::mem::take(&mut first) {
                            let _ = said.send(proto);
                        }
                        if let Frame::GuardianReq { body, .. } = f {
                            write_frame(&mut *tx.lock().unwrap(), id, &Frame::GuardianResp { head: resp_head(200, &[]), body }).unwrap();
                        }
                    }
                });
            }
        });
        (addr, protos)
    }

    #[test]
    fn with_the_links_keys_the_data_link_is_dialled_over_kk_and_a_gateway_from_before_still_gets_in() {
        use spark_link::accept::Proto;
        use spark_link::dial::Dial;
        use spark_link::kk::{self, StaticKey};
        let shared = [0x42u8; spark_link::KEY_LEN];
        let (node, gw, next_gw) = ([7u8; 32], [9u8; 32], [11u8; 32]);
        let public = |secret: [u8; 32]| *StaticKey::from_secret(secret).public();
        let (addr, protos) = system_with_keys(kk::LINE_DATA, node, vec![public(gw), public(next_gw)], Some(shared));
        let ask = |dial: Dial, addr: &str| {
            let link = DataLink::with_dial(addr, Some(dial), None).unwrap();
            // 300 KiB: many records of the channel in one frame, and back.
            let big = vec![0xa5u8; 300 << 10];
            let got = link.guardian(b"{}".to_vec(), big.clone(), Duration::from_secs(5)).map(|(_, body)| body == big);
            (got, link.up())
        };
        let next = |protos: &std::sync::mpsc::Receiver<Proto>| protos.recv_timeout(Duration::from_secs(5)).unwrap();

        // The gateway with its key and the node's public key: KK, and no shared key is needed.
        assert_eq!(ask(Dial::keys(StaticKey::from_secret(gw), vec![public(node)], None), &addr), (Ok(true), true));
        assert_eq!(next(&protos), Proto::Kk { key: 0 });
        // The gateway's next key, which the image already accepts (the key is changed without a new image).
        assert_eq!(ask(Dial::keys(StaticKey::from_secret(next_gw), vec![public(node)], Some(shared)), &addr), (Ok(true), true));
        assert_eq!(next(&protos), Proto::Kk { key: 1 });
        // A gateway from before the keys: the shared key, as it always was.
        assert_eq!(ask(Dial::shared(shared), &addr), (Ok(true), true));
        assert_eq!(next(&protos), Proto::Nnpsk0);
        // A gateway that was given the wrong public key for the node falls back to the shared key.
        assert_eq!(ask(Dial::keys(StaticKey::from_secret(gw), vec![public([13; 32])], Some(shared)), &addr), (Ok(true), true));
        assert_eq!(next(&protos), Proto::Nnpsk0);

        // Whoever has neither the gateway's key nor the shared key gets nothing.
        assert_eq!(ask(Dial::keys(StaticKey::from_secret([1; 32]), vec![public(node)], Some([1; spark_link::KEY_LEN])), &addr), (Err(ErrCode::Unavailable), false));
        // An image without the shared key: only the keys get in.
        let (strict, strict_protos) = system_with_keys(kk::LINE_DATA, node, vec![public(gw)], None);
        assert_eq!(ask(Dial::shared(shared), &strict), (Err(ErrCode::Unavailable), false));
        assert_eq!(ask(Dial::keys(StaticKey::from_secret(gw), vec![public(node)], Some(shared)), &strict), (Ok(true), true));
        assert_eq!(next(&strict_protos), Proto::Kk { key: 0 });
        // The data link's handshake is for the data line: the control line of the same node refuses it.
        let (control, control_protos) = system_with_keys(kk::LINE_CONTROL, node, vec![public(gw)], None);
        assert_eq!(ask(Dial::keys(StaticKey::from_secret(gw), vec![public(node)], None), &control), (Err(ErrCode::Unavailable), false));
        assert!(control_protos.try_recv().is_err() && protos.try_recv().is_err());
    }

    #[test]
    fn the_backoff_is_capped_low_for_a_node_that_was_up_and_jittered() {
        let mut b = BACKOFF_MIN;
        let mut never = BACKOFF_MIN;
        for _ in 0..20 {
            b = next_backoff(b, true);
            never = next_backoff(never, false);
        }
        assert_eq!((b, never), (RECONNECT_MAX, BACKOFF_MAX));
        assert_eq!(next_backoff(BACKOFF_MIN, true), BACKOFF_MIN * 2);
        let (lo, hi) = (RECONNECT_MAX - RECONNECT_MAX / JITTER, RECONNECT_MAX + RECONNECT_MAX / JITTER);
        let waits: Vec<Duration> = (0..200).map(|n| jittered(RECONNECT_MAX, n)).collect();
        assert!(waits.iter().all(|w| *w >= lo && *w <= hi), "{waits:?}");
        let distinct: std::collections::HashSet<_> = waits.iter().collect();
        assert!(distinct.len() > 100, "spread, not one value: {}", distinct.len());
    }

    /// GAPS D11: a node that was up goes down for a while (a crash, then a boot and the guardian's
    /// replay: connections refused or closed at once), then is back. The gateway's session is there
    /// within about a second of the node being ready — not after a backoff grown to 5 s.
    #[test]
    fn a_node_back_after_a_long_outage_is_reached_within_a_second() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let ready: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let down_for = Duration::from_millis(4000);
        let r = ready.clone();
        std::thread::spawn(move || {
            let mut n = 0;
            let mut lost_at: Option<Instant> = None;
            for s in l.incoming() {
                let mut s = s.unwrap();
                n += 1;
                if let Some(at) = lost_at {
                    if at.elapsed() < down_for {
                        continue; // booting: the connection is closed without a byte
                    }
                    r.lock().unwrap().get_or_insert(at + down_for);
                }
                s.write_all(&spark_proto::PREAMBLE).unwrap();
                write_frame(&mut s, 0, &Frame::Hello { system: format!("sys #{n}; {CAP_GUARDIAN}").into_bytes(), max_cells: 1 }).unwrap();
                while let Ok((id, f)) = read_frame(&mut s) {
                    if let Frame::GuardianReq { body, .. } = f {
                        if body == b"crash" {
                            lost_at = Some(Instant::now());
                            break;
                        }
                        write_frame(&mut s, id, &Frame::GuardianResp { head: resp_head(200, &[]), body }).unwrap();
                    }
                }
            }
        });
        let link = DataLink::new(&addr, None).unwrap();
        assert_eq!(link.guardian(b"{}".to_vec(), b"one".to_vec(), Duration::from_secs(3)).unwrap().1, b"one");
        assert_eq!(link.guardian(b"{}".to_vec(), b"crash".to_vec(), Duration::from_secs(3)), Err(ErrCode::Unavailable));
        let t = Instant::now();
        // the front's keeper thread: SPARK_LINK_CHECK_MS, 250 ms by default; 20 ms here
        while !link.maintain() {
            assert!(t.elapsed() < Duration::from_secs(15), "the node never came back");
            std::thread::sleep(Duration::from_millis(20));
        }
        let up = Instant::now();
        let ready = ready.lock().unwrap().expect("the node was ready");
        let late = up.saturating_duration_since(ready);
        // the cap with its jitter (1.2 s) and slack for a loaded host; a backoff grown to 5 s (before
        // 12.11) came ~2.2 s late here
        assert!(late <= Duration::from_millis(1500), "the session came {late:?} after the node was ready");
        assert_eq!(link.status().connects, 2);
        assert_eq!(link.guardian(b"{}".to_vec(), b"two".to_vec(), Duration::from_secs(3)).unwrap().1, b"two");
    }

    #[test]
    fn a_lost_link_fails_the_pending_and_comes_back() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut n = 0;
            for s in l.incoming() {
                n += 1;
                let mut s = s.unwrap();
                s.write_all(&spark_proto::PREAMBLE).unwrap();
                write_frame(&mut s, 0, &Frame::Hello { system: format!("sys #{n}; {CAP_GUARDIAN}").into_bytes(), max_cells: 1 }).unwrap();
                std::thread::spawn(move || {
                    while let Ok((id, f)) = read_frame(&mut s) {
                        if let Frame::GuardianReq { body, .. } = f {
                            if body == b"drop" {
                                return; // the connection ends with a request pending
                            }
                            write_frame(&mut s, id, &Frame::GuardianResp { head: resp_head(200, &[]), body }).unwrap();
                        }
                    }
                });
            }
        });
        let link = DataLink::new(&addr, None).unwrap();
        assert_eq!(link.guardian(b"{}".to_vec(), b"one".to_vec(), Duration::from_secs(3)).unwrap().1, b"one");
        assert_eq!(link.guardian(b"{}".to_vec(), b"drop".to_vec(), Duration::from_secs(3)), Err(ErrCode::Unavailable));
        // Down now; the backoff holds the next attempt for a moment, then it is back.
        let t = Instant::now();
        while !link.maintain() {
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(link.guardian(b"{}".to_vec(), b"two".to_vec(), Duration::from_secs(3)).unwrap().1, b"two");
        let st = link.status();
        assert_eq!(st.connects, 2);
        assert!(st.system.contains("#2"));
    }

    /// A system of one connection whose guardian takes requests in parts (GAPS D1b): whole
    /// `GuardianReq`s and gathered `GuardianPart`s go to `f`, whose frames are written back as
    /// they are. Keeps every frame it was sent (before it answers).
    fn parts_system(caps: &str, f: impl Fn(u64, Vec<u8>, Vec<u8>) -> Vec<Frame> + Send + 'static) -> (String, Arc<Mutex<Vec<Frame>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let caps = caps.to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(&spark_proto::PREAMBLE).unwrap();
            write_frame(&mut s, 0, &Frame::Hello { system: format!("test system; {caps}").into_bytes(), max_cells: 0 }).unwrap();
            let mut open: HashMap<u64, (Vec<u8>, Vec<u8>, u64)> = HashMap::new();
            while let Ok((id, fr)) = read_frame(&mut s) {
                let whole = match fr.clone() {
                    Frame::GuardianReq { head, body } => Some((head, body)),
                    Frame::GuardianPart { head, total, offset, data } => {
                        assert!(spark_proto::encode(id, &fr).len() <= spark_proto::DATA_FRAME_MAX && data.len() <= DATA_PART_MAX);
                        if offset == 0 {
                            open.insert(id, (head, Vec::new(), total));
                        }
                        let o = open.get_mut(&id).expect("a part of an open request");
                        assert_eq!((o.1.len() as u64, o.2), (offset, total), "parts in order");
                        o.1.extend_from_slice(&data);
                        if o.1.len() as u64 == total { open.remove(&id).map(|(h, b, _)| (h, b)) } else { None }
                    }
                    _ => None,
                };
                seen2.lock().unwrap().push(fr);
                if let Some((head, body)) = whole {
                    for reply in f(id, head, body) {
                        write_frame(&mut s, id, &reply).unwrap();
                    }
                }
            }
        });
        (addr, seen)
    }

    fn room_of(head: &[u8]) -> Option<usize> {
        let h: Value = serde_json::from_slice(head).unwrap();
        h["headers"].as_array().unwrap().iter().find(|p| p[0] == PARTS_HEADER).and_then(|p| p[1].as_str()?.parse().ok())
    }

    /// The answer `body` as a node with `caps=parts` sends it: whole if it fits, else in parts.
    fn answer_frames(body: Vec<u8>) -> Vec<Frame> {
        let whole = Frame::GuardianResp { head: resp_head(200, &[]), body: body.clone() };
        if spark_proto::encode(1, &whole).len() <= spark_proto::DATA_FRAME_MAX {
            return vec![whole];
        }
        pieces(body.len(), DATA_PART_MAX)
            .map(|(at, n)| Frame::GuardianPart { head: if at == 0 { resp_head(200, &[]) } else { Vec::new() }, total: body.len() as u64, offset: at as u64, data: body[at..at + n].to_vec() })
            .collect()
    }

    /// GAPS D1b: with a system that says `caps=parts`, a request over one message goes in parts
    /// and an answer over one message comes back in parts, up to what the caller asked for; a
    /// message that fits stays one. 1 MiB both ways.
    #[test]
    fn a_request_and_an_answer_over_one_message_go_in_parts_with_caps_parts() {
        let (addr, sys) = parts_system("caps=guardian caps=parts", |_, head, body| {
            // echo: the body back, in parts if the request let it
            match room_of(&head) {
                Some(room) if body.len() <= room => answer_frames(body),
                _ if spark_proto::encode(1, &Frame::GuardianResp { head: resp_head(200, &[]), body: body.clone() }).len() > spark_proto::DATA_FRAME_MAX => {
                    vec![Frame::GuardianResp { head: resp_head(503, &[]), body: br#"{"error":"unavailable"}"#.to_vec() }]
                }
                _ => vec![Frame::GuardianResp { head: resp_head(200, &[]), body }],
            }
        });
        let link = DataLink::new(&addr, None).unwrap();
        let head = || json!({"method": "PUT", "path": "/internal/kv/default/k", "query": "", "headers": [["x-uno-account", "7"]]}).to_string().into_bytes();
        let mib: Vec<u8> = (0..1usize << 20).map(|i| (i * 7) as u8).collect();
        let t = Duration::from_secs(5);
        // a message that fits: one GuardianReq, one GuardianResp
        assert_eq!(link.guardian_room(head(), b"small".to_vec(), t, 1 << 20).unwrap().1, b"small");
        assert!(link.status().caps_parts);
        // 1 MiB to the node and back
        let (rh, rb) = link.guardian_room(head(), mib.clone(), t, 1 << 20).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&rh).unwrap()["status"], 200);
        assert!(rb == mib, "1 MiB back ({} bytes)", rb.len());
        let st = link.status();
        assert!(st.parts_sent == 4 && st.parts_got == 4 && st.parts_refused == 0, "{st:?}");
        // the largest request sent in parts, and one byte more: TOO_LARGE before it travels
        assert_eq!(link.guardian_room(head(), vec![1; PARTS_REQ_MAX], t, PARTS_REQ_MAX).unwrap().1.len(), PARTS_REQ_MAX);
        assert_eq!(link.guardian_room(head(), vec![1; PARTS_REQ_MAX + 1], t, PARTS_REQ_MAX), Err(ErrCode::TooLarge));
        // a caller that asks for one message (`guardian`, the space calls): no x-uno-parts, so
        // the node keeps to one message ("ask for less")
        assert_eq!(serde_json::from_slice::<Value>(&link.guardian(head(), mib.clone(), t).unwrap().0).unwrap()["status"], 503);
        let seen = sys.lock().unwrap();
        let reqs = seen.iter().filter(|f| matches!(f, Frame::GuardianReq { .. })).count();
        let firsts: Vec<&Vec<u8>> = seen.iter().filter_map(|f| match f {
            Frame::GuardianPart { head, offset: 0, .. } => Some(head),
            _ => None,
        }).collect();
        assert_eq!((reqs, firsts.len()), (1, 3), "the small request whole; three in parts");
        assert_eq!(room_of(firsts[0]), Some(1 << 20));
        assert_eq!(room_of(firsts[2]), None, "guardian() does not ask for parts");
    }

    /// GAPS D1b, the other side of the rollout: a node without `caps=parts` (an old one) gets no
    /// parts and no `x-uno-parts`; a request over one message is `TOO_LARGE` here, as before.
    #[test]
    fn an_old_node_gets_one_message_and_the_old_limit() {
        let (addr, sys) = parts_system(CAP_GUARDIAN, |_, head, body| {
            assert_eq!(room_of(&head), None, "no x-uno-parts to an old node");
            vec![Frame::GuardianResp { head: resp_head(200, &[]), body }]
        });
        let link = DataLink::new(&addr, None).unwrap();
        let head = || json!({"method": "PUT", "path": "/internal/kv/default/k", "query": "", "headers": []}).to_string().into_bytes();
        let t = Duration::from_secs(5);
        let fits = spark_proto::DATA_FRAME_MAX - 200;
        assert_eq!(link.guardian_room(head(), vec![2; fits], t, 1 << 20).unwrap().1.len(), fits);
        assert_eq!(link.guardian_room(head(), vec![2; 1 << 20], t, 1 << 20), Err(ErrCode::TooLarge));
        assert!(!link.status().caps_parts);
        let seen = sys.lock().unwrap();
        assert!(seen.iter().all(|f| matches!(f, Frame::GuardianReq { .. })) && seen.len() == 1, "{} frames", seen.len());
    }

    /// GAPS D1b: `env.KV.batch` with one 1 MiB value (a paid plan) goes to a node with
    /// `caps=parts` in parts — its JSON, the value in base64, is ~1.4 MiB, up to [`PARTS_REQ_MAX`]
    /// — and comes back with its versions; two 1 MiB values are `TOO_LARGE` before they travel. A
    /// node of the put's bound (1 MiB + 64 KiB, before the batch's) refuses it: `TOO_LARGE`.
    /// Free (64 KiB) is as before: a batch of a 64 KiB value is one message.
    #[test]
    fn a_batch_of_one_mib_value_goes_in_parts_and_an_old_bound_is_too_large() {
        use crate::backends::{Kv, KvOp, KvQuota};
        use base64::Engine as _;
        let node = |bound: usize| {
            parts_system("caps=guardian caps=parts", move |_, _, body| {
                if body.len() > bound {
                    return vec![Frame::GuardianResp { head: resp_head(413, &[]), body: br#"{"error":"too_large"}"#.to_vec() }];
                }
                let v: Value = serde_json::from_slice(&body).unwrap();
                let ops = v["ops"].as_array().unwrap();
                let put = base64::engine::general_purpose::STANDARD.decode(ops[0]["value_b64"].as_str().unwrap()).unwrap();
                assert_eq!(put.len(), 1 << 20);
                let versions: Vec<u64> = (1..=ops.len() as u64).collect();
                vec![Frame::GuardianResp { head: resp_head(200, &[]), body: json!({ "versions": versions }).to_string().into_bytes() }]
            })
        };
        let put = |key: &str, n: usize| KvOp::Put { key: key.into(), value: vec![0xa5; n], ttl_s: None, if_version: None };
        let paid = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };
        let (addr, sys) = node(PARTS_REQ_MAX);
        let kv = crate::kv_link::LinkKv::new(DataLink::new(&addr, None).unwrap(), Duration::from_secs(5));
        assert_eq!(kv.batch(7, "default", &[put("a", 1 << 20), KvOp::Delete { key: "b".into(), if_version: None }], &paid), Ok(vec![1, 2]));
        assert!(sys.lock().unwrap().iter().filter(|f| matches!(f, Frame::GuardianPart { .. })).count() > 1, "in parts");
        let n = sys.lock().unwrap().len();
        assert_eq!(kv.batch(7, "default", &[put("a", 1 << 20), put("c", 1 << 20)], &paid), Err(ErrCode::TooLarge));
        assert_eq!(sys.lock().unwrap().len(), n, "two 1 MiB values never travel");
        // Free: over its 64 KiB refused here; a 64 KiB value in one message
        let free = KvQuota { bytes: 1 << 20, value_max: 64 << 10 };
        assert_eq!(kv.batch(7, "default", &[put("a", (64 << 10) + 1)], &free), Err(ErrCode::TooLarge));
        // the old bound: the node gathers no more than the put's 1 MiB + 64 KiB and says 413
        let (addr, _) = node((1 << 20) + (64 << 10));
        let old = crate::kv_link::LinkKv::new(DataLink::new(&addr, None).unwrap(), Duration::from_secs(5));
        assert_eq!(old.batch(7, "default", &[put("a", 1 << 20)], &paid), Err(ErrCode::TooLarge));
    }

    /// GAPS D1b: a node that lies in its answer's parts — more than the caller asked for, a gap, a
    /// part nobody asked for, a part of no request — gets `UNAVAILABLE` for that request (never a
    /// buffer over the caller's bound), and the link goes on.
    #[test]
    fn a_lying_nodes_parts_are_unavailable_and_the_link_goes_on() {
        let (addr, _sys) = parts_system("caps=guardian caps=parts", |_, _, body| {
            let p = |total: u64, offset: u64, n: usize| Frame::GuardianPart { head: if offset == 0 { resp_head(200, &[]) } else { Vec::new() }, total, offset, data: vec![9; n] };
            match body.as_slice() {
                b"over" => vec![p(1 << 20, 0, 1000)],
                b"gap" => vec![p(300_000, 0, 1000), p(300_000, 2000, 1000)],
                b"repeat" => vec![p(300_000, 0, 1000), p(300_000, 1000, 1000), p(300_000, 1000, 1000)],
                b"total" => vec![p(300_000, 0, 1000), p(300_001, 1000, 299_000)],
                b"stray" => vec![p(300_000, 5000, 1000), Frame::GuardianResp { head: resp_head(200, &[]), body: b"late".to_vec() }],
                _ => vec![Frame::GuardianResp { head: resp_head(200, &[]), body }],
            }
        });
        let link = DataLink::new(&addr, None).unwrap();
        let head = || json!({"method": "GET", "path": "/internal/kv/default/k", "query": "", "headers": []}).to_string().into_bytes();
        let t = Duration::from_secs(5);
        for (what, room) in [("over", 4096), ("gap", 1 << 20), ("repeat", 1 << 20), ("total", 1 << 20), ("over", 0)] {
            assert_eq!(link.guardian_room(head(), what.as_bytes().to_vec(), t, room), Err(ErrCode::Unavailable), "{what} (room {room})");
        }
        assert_eq!(link.guardian_room(head(), b"stray".to_vec(), t, 1 << 20), Err(ErrCode::Unavailable), "a part with no first one ends the request it names; the late answer finds nobody");
        assert_eq!(link.status().parts_refused, 6);
        assert_eq!(link.guardian_room(head(), b"still here".to_vec(), t, 1 << 20).unwrap().1, b"still here");
        assert!(link.up());
    }
}
