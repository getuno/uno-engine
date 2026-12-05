// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The sender for a host with threads (N): `append` from under the store lock, `wait` for the
//! keeper's ACK before answering the client; a link thread that connects, catches up and
//! reconnects; a reader thread per connection for ACKs. Nothing here blocks the store beyond a
//! mutex and a push.
//!
//! The copy's state as the host sees it: [`Replicator::acked`] (durable on the keeper),
//! [`Replicator::last`] (handed to the window), [`Replicator::status`] (connecting / synced /
//! failed for good). `Failed` is final: a fork, a key mismatch, the keeper ahead of us — every
//! `wait` then fails at once and an operator decides (nothing is overwritten on either side).
//!
//! Whether the keeper is known away ([`crate::away`] — the node's rule):
//! [`Replicator::away`]; [`Replicator::confirm`] is the answer's wait that does not wait for a
//! keeper known away (a connection that broke or could not be made, or a `confirm` that waited
//! its whole timeout), until it is back and caught up. [`Replicator::wait`] is unchanged.

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{eprintln, format, vec};

use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::away::Away;
use crate::chain::{Hash, Lsn};
use crate::frame::Frame;
use crate::link::{self, Event, Tx};
use crate::outbox::{Catchup, Fatal, Outbox, Resume, Window};
use crate::sign::{NodeKey, NodePub, verify_ack};

pub struct Config {
    pub addr: String,
    pub psk: [u8; 32],
    pub key: NodeKey,
    pub keeper_pub: NodePub,
    pub stream: String,
    pub window: Window,
    pub connect_timeout: Duration,
    /// Silence on the link before a ping (also how long STATE may take).
    pub read_timeout: Duration,
    pub backoff_max: Duration,
    pub quiet: bool,
    /// Where a catch-up may start reading the local journal (see [`Anchor`]). `None`: from
    /// batch 1 (a journal that keeps every batch, e.g. host N's `store.log`).
    pub anchor: Option<Anchor>,
    /// Re-seeds a keeper the journal cannot catch up (see [`Seeder`]). `None`: fail instead.
    pub seed: Option<Seeder>,
    /// How long the keeper may take to make a seed durable before we give up the connection.
    pub seed_timeout: Duration,
}

impl Config {
    pub fn new(addr: &str, psk: [u8; 32], key: NodeKey, keeper_pub: NodePub, stream: &str) -> Config {
        Config { addr: addr.into(), psk, key, keeper_pub, stream: stream.into(), window: Window::default(), connect_timeout: Duration::from_secs(3), read_timeout: Duration::from_secs(10), backoff_max: Duration::from_secs(2), quiet: false, anchor: None, seed: None, seed_timeout: Duration::from_secs(120) }
    }
}

/// Reads batch `lsn` (1-based) of the local journal: used when the keeper is behind the window
/// (it lost its copy, or the window overflowed under `Overflow::Detach`) — see [`Catchup`].
/// `None` while a catch-up needs the batch drops the connection and the catch-up starts again
/// after the next STATE (a batch not written yet is not a fork).
pub type Source = Box<dyn Fn(Lsn) -> Option<(String, Vec<u8>)> + Send + Sync>;

/// `anchor(keeper)` → a point `(lsn, hash)` of our own chain with `lsn <= keeper` from which
/// the local journal still holds every batch (`lsn + 1 ..`): a catch-up reads from there instead
/// of from batch 1 (a journal with checkpoints dropped its first batches; and a catch-up then
/// costs the keeper's lag, not the whole journal). `None`: the journal no longer reaches back to
/// the keeper's position — the keeper cannot be caught up from this node (final, an operator
/// re-seeds the keeper, or [`Config::seed`] does it).
pub type Anchor = Box<dyn Fn(Lsn) -> Option<(Lsn, Hash)> + Send + Sync>;

/// A snapshot of the store to re-seed a keeper with: `(lsn, hash, snapshot)` — the chain point
/// the snapshot is as of (a checkpoint from which the local journal holds every later batch, so
/// a catch-up can continue from it) and the snapshot bytes. The sender sends it as SEED +
/// SEEDDATA, waits for the keeper's ACK of `(lsn, hash)`, then continues from `lsn + 1`. `None`:
/// nothing to seed with (the keeper stays failed).
pub type Seeder = Box<dyn Fn() -> Option<(Lsn, Hash, Vec<u8>)> + Send + Sync>;

/// A SEEDDATA piece.
pub const SEED_PIECE: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Connecting,
    Synced,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitError {
    Timeout,
    Failed(String),
    /// [`Replicator::confirm`]: the keeper is known away — not waited for.
    Away,
}

impl core::fmt::Display for WaitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WaitError::Timeout => f.write_str("the copy did not confirm in time"),
            WaitError::Failed(s) => write!(f, "the copy failed: {s}"),
            WaitError::Away => f.write_str("the copy keeper is away (its connection broke or it stopped confirming); nothing waits for it until it is back and caught up"),
        }
    }
}

struct St {
    outbox: Outbox,
    status: Status,
    /// A catch-up from the journal in progress (driven by the send loop, lock released per batch).
    catchup: Option<Catchup>,
    pongs: Vec<[u8; 8]>,
    ping: Option<u64>,
    /// Bumped per connection; the reader of an older one stops.
    link_gen: u64,
    reader_done: bool,
    /// The reader asks the link thread to reconnect (a gap NACK, dead link).
    reconnect: bool,
    current: Option<TcpStream>,
    /// Keeper known away; answers [`Replicator::confirm`] did not hold because of it.
    away: Away,
    unheld: u64,
}

struct Shared {
    cfg: Config,
    source: Source,
    st: Mutex<St>,
    send_cv: Condvar,
    ack_cv: Condvar,
    stop: AtomicBool,
    pub connects: AtomicU64,
    pub seeds: AtomicU64,
}

pub struct Replicator {
    sh: Arc<Shared>,
    link: Option<JoinHandle<()>>,
}

impl Replicator {
    /// `last`, `head`: the local journal's last LSN and chain head ([`crate::chain::fold`]).
    pub fn start(cfg: Config, last: Lsn, head: Hash, source: Source) -> Replicator {
        let outbox = Outbox::new(&cfg.stream, cfg.key.clone(), last, head, cfg.window);
        let st = St { outbox, status: Status::Connecting, catchup: None, pongs: Vec::new(), ping: None, link_gen: 0, reader_done: true, reconnect: false, current: None, away: Away::default(), unheld: 0 };
        let sh = Arc::new(Shared { cfg, source, st: Mutex::new(st), send_cv: Condvar::new(), ack_cv: Condvar::new(), stop: AtomicBool::new(false), connects: AtomicU64::new(0), seeds: AtomicU64::new(0) });
        let s2 = sh.clone();
        let link = std::thread::Builder::new().name("uno-repl-link".into()).spawn(move || s2.run()).expect("spawn");
        Replicator { sh, link: Some(link) }
    }

    fn lock(&self) -> MutexGuard<'_, St> {
        self.sh.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn acked(&self) -> Lsn {
        self.lock().outbox.acked()
    }
    pub fn last(&self) -> Lsn {
        self.lock().outbox.last()
    }
    pub fn head(&self) -> Hash {
        self.lock().outbox.head()
    }
    pub fn status(&self) -> Status {
        self.lock().status.clone()
    }
    pub fn connects(&self) -> u64 {
        self.sh.connects.load(Ordering::Relaxed)
    }
    /// Keepers re-seeded so far.
    pub fn seeds(&self) -> u64 {
        self.sh.seeds.load(Ordering::Relaxed)
    }
    /// Batches only in the journal, not in the window (after an overflow under `Detach`).
    pub fn hole(&self) -> Lsn {
        self.lock().outbox.hole()
    }

    /// Waits for room in the window for a batch of `len` bytes. Call before writing the local
    /// journal, so that a refused write touches nothing.
    pub fn reserve(&self, len: usize, timeout: Duration) -> Result<(), WaitError> {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        loop {
            if let Status::Failed(e) = &st.status {
                return Err(WaitError::Failed(e.clone()));
            }
            if st.outbox.has_room(len) {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WaitError::Timeout);
            }
            st = self.sh.ack_cv.wait_timeout(st, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Hands one batch to the window (never blocks; see [`Replicator::reserve`]): its LSN.
    pub fn append(&self, space: &str, batch: &[u8]) -> Lsn {
        let mut st = self.lock();
        let lsn = st.outbox.push(space, batch);
        drop(st);
        self.sh.send_cv.notify_all();
        lsn
    }

    /// Returns when the keeper has acknowledged `lsn` (durable on the copy).
    pub fn wait(&self, lsn: Lsn, timeout: Duration) -> Result<(), WaitError> {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        loop {
            if st.outbox.acked() >= lsn {
                return Ok(());
            }
            if let Status::Failed(e) = &st.status {
                return Err(WaitError::Failed(e.clone()));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WaitError::Timeout);
            }
            st = self.sh.ack_cv.wait_timeout(st, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Whether the keeper is known away ([`crate::away`]): a connection that broke or
    /// could not be made, or a [`Replicator::confirm`] that waited its whole timeout; until the
    /// link is synced and the keeper confirmed everything appended when it synced.
    pub fn away(&self) -> bool {
        let mut st = self.lock();
        self.sh.check_back(&mut st);
        st.away.is_away()
    }

    /// `(times away, times back, answers not held)` so far.
    pub fn away_counts(&self) -> (u64, u64, u64) {
        let st = self.lock();
        (st.away.downs, st.away.ups, st.unheld)
    }

    /// An answer's wait: as [`Replicator::wait`], but a keeper known away is not waited
    /// for — `Err(Away)` at once (and for everyone waiting, the moment it becomes known); a wait
    /// that runs out its `timeout` makes the keeper known away (one answer per outage pays it).
    pub fn confirm(&self, lsn: Lsn, timeout: Duration) -> Result<(), WaitError> {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        loop {
            if st.outbox.acked() >= lsn {
                return Ok(());
            }
            if let Status::Failed(e) = &st.status {
                return Err(WaitError::Failed(e.clone()));
            }
            self.sh.check_back(&mut st);
            if st.away.is_away() {
                st.unheld += 1;
                return Err(WaitError::Away);
            }
            let now = Instant::now();
            if now >= deadline {
                self.sh.went_away(&mut st, &format!("lsn {lsn} not confirmed in {} ms", timeout.as_millis()));
                return Err(WaitError::Timeout);
            }
            st = self.sh.ack_cv.wait_timeout(st, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Stops the link thread and closes the connection.
    pub fn stop(mut self) {
        self.shutdown();
        if let Some(h) = self.link.take() {
            let _ = h.join();
        }
    }

    fn shutdown(&self) {
        self.sh.stop.store(true, Ordering::Relaxed);
        if let Some(c) = &self.lock().current {
            let _ = c.shutdown(Shutdown::Both);
        }
        self.sh.send_cv.notify_all();
        self.sh.ack_cv.notify_all();
    }
}

impl Drop for Replicator {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(h) = self.link.take() {
            let _ = h.join();
        }
    }
}

impl Shared {
    fn log(&self, s: &str) {
        if !self.cfg.quiet {
            eprintln!("[repl] {s}");
        }
    }

    /// The keeper is known away; whoever waits in `confirm` stops waiting.
    fn went_away(&self, st: &mut St, why: &str) {
        if st.away.went() {
            self.log(&format!("{}: the keeper is away ({why}): answers do not wait for it until it is back and caught up", self.cfg.addr));
        }
        self.ack_cv.notify_all();
    }

    /// Back once synced and caught up to what was appended at the sync.
    fn check_back(&self, st: &mut St) {
        let synced = st.status == Status::Synced && st.current.is_some();
        let (last, acked) = (st.outbox.last(), st.outbox.acked());
        if st.away.check(synced, last, acked) {
            self.log(&format!("{}: the keeper is back and caught up at lsn {acked}: answers wait for it again ({} went out without it meanwhile)", self.cfg.addr, st.unheld));
        }
    }

    fn fail(&self, st: &mut St, why: String) {
        self.log(&format!("FAILED: {why}"));
        st.status = Status::Failed(why);
        if let Some(c) = &st.current {
            let _ = c.shutdown(Shutdown::Both);
        }
        self.ack_cv.notify_all();
        self.send_cv.notify_all();
    }

    fn run(self: &Arc<Self>) {
        let mut backoff = Duration::from_millis(100);
        while !self.stop.load(Ordering::Relaxed) {
            if matches!(self.st.lock().unwrap_or_else(|e| e.into_inner()).status, Status::Failed(_)) {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let r = self.session();
            if !self.stop.load(Ordering::Relaxed) {
                // The connection broke, or could not be made: the keeper is away.
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                if !matches!(st.status, Status::Failed(_)) {
                    let why = match &r {
                        Ok(()) => "the link ended".to_string(),
                        Err(e) => e.to_string(),
                    };
                    self.went_away(&mut st, &why);
                }
            }
            match r {
                Ok(()) => backoff = Duration::from_millis(100),
                Err(e) => {
                    if !self.stop.load(Ordering::Relaxed) {
                        self.log(&format!("{}: {e}; retry in {} ms", self.cfg.addr, backoff.as_millis()));
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(self.cfg.backoff_max);
                    }
                }
            }
        }
    }

    /// One connection: handshake, HELLO, STATE, catch-up, then the send loop until it breaks.
    fn session(self: &Arc<Self>) -> std::io::Result<()> {
        let addr = self.cfg.addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
        let stream = TcpStream::connect_timeout(&addr, self.cfg.connect_timeout)?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(self.cfg.read_timeout))?;
        let (mut tx, mut rx, _hello) = link::connect(stream, &self.cfg.psk)?;
        self.connects.fetch_add(1, Ordering::Relaxed);
        let hello = self.st.lock().unwrap_or_else(|e| e.into_inner()).outbox.hello();
        tx.send_frame(&hello.encode())?;
        // STATE first (within the read timeout), or a NACK for the stream.
        let (lsn, hash) = loop {
            match rx.recv()? {
                Event::Frame(f) => match Frame::decode(&f) {
                    Ok(Frame::State { lsn, hash }) => break (lsn, hash),
                    Ok(Frame::Nack { reason, .. }) => {
                        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                        self.fail(&mut st, format!("the keeper refused the stream: {reason:?}"));
                        return Ok(());
                    }
                    _ => return Err(std::io::Error::other("expected STATE")),
                },
                Event::Ping(e) => tx.pong(&e)?,
                Event::Idle => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no STATE from the keeper")),
                Event::Closed(_) => return Err(std::io::Error::other("closed before STATE")),
                Event::Pong(_) => {}
            }
        };
        // Where a catch-up would start (computed before taking our lock: the anchor reads the
        // host's own chain under its lock).
        let mut anchor = match &self.cfg.anchor {
            None => Some((0, crate::chain::GENESIS)),
            Some(a) => a(lsn),
        };
        let (mut lsn, mut hash) = (lsn, hash);
        if anchor.is_none() && lsn < self.st.lock().unwrap_or_else(|e| e.into_inner()).outbox.floor() {
            // The journal cannot catch the keeper up: re-seed it, if the host gave us a way.
            let Some(seeder) = &self.cfg.seed else {
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                self.fail(&mut st, format!("the keeper has lsn {lsn}, but the local journal no longer holds the batches after it (checkpointed): the copy cannot be caught up from this node; re-seed the keeper"));
                return Ok(());
            };
            let Some((s_lsn, s_hash, snapshot)) = seeder() else {
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                self.fail(&mut st, format!("the keeper has lsn {lsn}, the local journal no longer holds the batches after it and there is no snapshot to re-seed it with"));
                return Ok(());
            };
            if s_lsn <= lsn {
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                self.fail(&mut st, format!("the keeper has lsn {lsn}, our newest snapshot is as of lsn {s_lsn}: cannot re-seed it from this node"));
                return Ok(());
            }
            self.log(&format!("keeper has lsn {lsn}, our journal starts after it: re-seeding it with the snapshot as of lsn {s_lsn} ({} bytes)", snapshot.len()));
            match self.send_seed(&mut tx, &mut rx, s_lsn, &s_hash, &snapshot)? {
                Ok(()) => {
                    self.seeds.fetch_add(1, Ordering::Relaxed);
                    self.log(&format!("keeper re-seeded at lsn {s_lsn}"));
                    anchor = Some((s_lsn, s_hash));
                    lsn = s_lsn;
                    hash = s_hash;
                }
                Err(reason) => {
                    let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                    self.fail(&mut st, format!("the keeper refused the seed (lsn {s_lsn}): {reason:?}"));
                    return Ok(());
                }
            }
        }
        let lgen = {
            let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
            st.link_gen += 1;
            st.reader_done = false;
            st.reconnect = false;
            st.pongs.clear();
            st.ping = None;
            st.current = Some(rx.stream().try_clone()?);
            st.catchup = None;
            match st.outbox.on_state(lsn, hash) {
                Err(f) => {
                    self.fail(&mut st, fatal_text(&f));
                    return Ok(());
                }
                Ok(Resume::FromWindow) => {}
                Ok(Resume::FromJournal { keeper, keeper_hash }) => {
                    let Some((from, from_hash)) = anchor else {
                        self.fail(&mut st, format!("the keeper has lsn {keeper}, but the local journal no longer holds the batches after it (checkpointed): the copy cannot be caught up from this node; re-seed the keeper"));
                        return Ok(());
                    };
                    let c = match st.outbox.begin_catchup_at(keeper, keeper_hash, from, from_hash) {
                        Ok(c) => c,
                        Err(f) => {
                            self.fail(&mut st, fatal_text(&f));
                            return Ok(());
                        }
                    };
                    self.log(&format!("keeper has lsn {keeper}, the window starts after {}: re-sending from the journal (reading from lsn {})", c.floor(), from + 1));
                    st.catchup = Some(c);
                }
            }
            st.status = Status::Synced;
            self.check_back(&mut st);
            st.link_gen
        };
        self.ack_cv.notify_all();
        self.log(&format!("{}: synced, keeper at lsn {lsn}", self.cfg.addr));
        let me = self.clone();
        let reader = std::thread::spawn(move || me.reader(rx, lgen));
        let r = self.send_loop(&mut tx, lgen);
        tx.shutdown();
        {
            let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
            st.outbox.on_disconnect();
            st.catchup = None;
            if st.status == Status::Synced {
                st.status = Status::Connecting;
            }
            st.link_gen += 1;
            st.current = None;
        }
        let _ = reader.join();
        r
    }

    /// SEED + SEEDDATA, then the keeper's answer: `Ok(Ok(()))` on its ACK of the seed, `Ok(Err)`
    /// on a NACK, `Err` when the link failed (the session is retried).
    fn send_seed(&self, tx: &mut Tx, rx: &mut link::Rx, lsn: Lsn, hash: &Hash, snapshot: &[u8]) -> std::io::Result<Result<(), crate::frame::Reason>> {
        use sha2::Digest as _;
        let digest: Hash = sha2::Sha256::digest(snapshot).into();
        let total = snapshot.len() as u64;
        let sig = self.cfg.key.sign_seed(&self.cfg.stream, lsn, hash, total, &digest);
        tx.send_frame(&Frame::Seed { lsn, hash: *hash, total, digest, sig }.encode())?;
        let mut offset = 0usize;
        loop {
            let end = (offset + SEED_PIECE).min(snapshot.len());
            if let Err(e) = tx.send_frame(&Frame::SeedData { offset: offset as u64, data: snapshot[offset..end].to_vec() }.encode()) {
                // The keeper may have refused and hung up: its NACK, if it reached us, is the answer.
                if let Ok(Event::Frame(f)) = rx.recv() {
                    if let Ok(Frame::Nack { reason, .. }) = Frame::decode(&f) {
                        return Ok(Err(reason));
                    }
                }
                return Err(e);
            }
            offset = end;
            if offset >= snapshot.len() {
                break;
            }
        }
        let deadline = Instant::now() + self.cfg.seed_timeout;
        loop {
            match rx.recv()? {
                Event::Frame(f) => match Frame::decode(&f) {
                    Ok(Frame::Ack { lsn: l, hash: h, sig }) => {
                        if !verify_ack(&self.cfg.keeper_pub, &self.cfg.stream, l, &h, &sig) {
                            return Err(std::io::Error::other("an ACK with a bad keeper signature (wrong keeper key?)"));
                        }
                        if l != lsn || h != *hash {
                            return Err(std::io::Error::other(format!("the keeper acknowledged lsn {l} instead of the seed (lsn {lsn})")));
                        }
                        return Ok(Ok(()));
                    }
                    Ok(Frame::Nack { reason, .. }) => return Ok(Err(reason)),
                    _ => return Err(std::io::Error::other("expected the seed's ACK")),
                },
                Event::Ping(e) => tx.pong(&e)?,
                Event::Idle => {
                    if Instant::now() >= deadline {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the keeper did not confirm the seed in time"));
                    }
                    tx.ping(0)?;
                }
                Event::Closed(_) => return Err(std::io::Error::other("closed while seeding")),
                Event::Pong(_) => {}
            }
        }
    }

    fn send_loop(&self, tx: &mut Tx, lgen: u64) -> std::io::Result<()> {
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut pongs: Vec<[u8; 8]> = Vec::new();
        loop {
            let mut ping;
            {
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if self.stop.load(Ordering::Relaxed) || st.link_gen != lgen || st.reader_done || !matches!(st.status, Status::Synced) {
                        return if st.reconnect { Err(std::io::Error::other("the keeper asked us to resend (gap)")) } else { Ok(()) };
                    }
                    pongs.append(&mut st.pongs);
                    ping = st.ping.take();
                    if st.catchup.is_some() {
                        break; // fed below, outside the lock
                    }
                    if !st.outbox.is_synced() {
                        // The window overflowed (`Overflow::Detach`) while the keeper lagged: a
                        // hole opened before the window. A new STATE starts its catch-up.
                        return Err(std::io::Error::other("the window overflowed while the keeper lagged; resyncing from the journal"));
                    }
                    while let Some(e) = st.outbox.next_to_send() {
                        frames.push(e.frame().encode());
                        if frames.len() >= 64 {
                            break;
                        }
                    }
                    if !frames.is_empty() || !pongs.is_empty() || ping.is_some() {
                        break;
                    }
                    st = self.send_cv.wait_timeout(st, Duration::from_millis(500)).unwrap_or_else(|e| e.into_inner()).0;
                }
            }
            // Catch-up: journal batches one at a time, the lock held only to step the chain.
            for _ in 0..64 {
                let wanted = {
                    let st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                    match &st.catchup {
                        Some(c) => c.wanted(),
                        None => break,
                    }
                };
                let read = wanted.and_then(|l| (self.source)(l));
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                if st.link_gen != lgen {
                    break;
                }
                let Some(mut c) = st.catchup.take() else { break };
                match (wanted, read) {
                    (Some(_), Some((space, batch))) => match c.step(&self.cfg.key, &self.cfg.stream, &space, &batch) {
                        Ok(Some(e)) => {
                            st.outbox.on_catchup_sent(e.lsn, e.hash);
                            frames.push(e.frame().encode());
                            st.catchup = Some(c);
                        }
                        Ok(None) => st.catchup = Some(c),
                        Err(f) => {
                            self.fail(&mut st, fatal_text(&f));
                            return Ok(());
                        }
                    },
                    (Some(l), None) => {
                        // Not readable now (not written yet, or a read error): not a fork. Drop
                        // the connection; the next STATE starts the catch-up again.
                        st.catchup = Some(c);
                        return Err(std::io::Error::other(format!("batch {l} is not readable from the local journal")));
                    }
                    (None, _) => match c.finish() {
                        Ok(()) if st.outbox.floor() > c.floor() => {
                            // The window overflowed meanwhile: more of it is only in the journal.
                            let (k, h) = c.head();
                            match st.outbox.begin_catchup_at(k, h, k, h) {
                                Ok(c2) => st.catchup = Some(c2),
                                Err(f) => {
                                    self.fail(&mut st, fatal_text(&f));
                                    return Ok(());
                                }
                            }
                        }
                        Ok(()) => {
                            self.log(&format!("journal re-sent up to lsn {}; now the window", c.floor()));
                            st.outbox.on_resynced();
                            self.send_cv.notify_all();
                        }
                        Err(f) => {
                            self.fail(&mut st, fatal_text(&f));
                            return Ok(());
                        }
                    },
                }
            }
            for p in pongs.drain(..) {
                tx.pong(&p)?;
            }
            if let Some(seq) = ping {
                tx.ping(seq)?;
            }
            for f in frames.drain(..) {
                tx.send_frame(&f)?;
            }
        }
    }

    /// ACKs and NACKs of one connection.
    fn reader(&self, mut rx: link::Rx, lgen: u64) {
        let mut idle = 0u32;
        let mut seq = 0u64;
        loop {
            let ev = rx.recv();
            let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
            if st.link_gen != lgen {
                break;
            }
            match ev {
                Ok(Event::Frame(f)) => {
                    idle = 0;
                    match Frame::decode(&f) {
                        Ok(Frame::Ack { lsn, hash, sig }) => {
                            if !verify_ack(&self.cfg.keeper_pub, &self.cfg.stream, lsn, &hash, &sig) {
                                self.fail(&mut st, "an ACK with a bad keeper signature (wrong keeper key?)".into());
                                break;
                            }
                            match st.outbox.on_ack(lsn, hash) {
                                Ok(()) => {
                                    self.check_back(&mut st);
                                    self.ack_cv.notify_all();
                                }
                                Err(f) => {
                                    self.fail(&mut st, fatal_text(&f));
                                    break;
                                }
                            }
                        }
                        Ok(Frame::Nack { expected, hash, reason }) => match st.outbox.on_nack(expected, hash, reason) {
                            Err(f) => {
                                self.fail(&mut st, fatal_text(&f));
                                break;
                            }
                            Ok(_) => {
                                // Simplest correct path: reconnect, STATE tells where to resume.
                                self.log(&format!("keeper: gap, it expects lsn {expected}; reconnecting"));
                                st.reconnect = true;
                                break;
                            }
                        },
                        _ => {}
                    }
                }
                Ok(Event::Ping(e)) => {
                    idle = 0;
                    st.pongs.push(e);
                    self.send_cv.notify_all();
                }
                Ok(Event::Pong(_)) => idle = 0,
                Ok(Event::Idle) => {
                    idle += 1;
                    if idle >= 2 {
                        self.log("the keeper stopped answering; reconnecting");
                        break;
                    }
                    seq += 1;
                    st.ping = Some(seq);
                    self.send_cv.notify_all();
                    continue;
                }
                Ok(Event::Closed(_)) | Err(_) => break,
            }
        }
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.link_gen == lgen {
            st.reader_done = true;
            if let Some(c) = &st.current {
                let _ = c.shutdown(Shutdown::Both);
            }
        }
        self.send_cv.notify_all();
    }
}

fn fatal_text(f: &Fatal) -> String {
    match f {
        Fatal::Fork { lsn } => format!("the keeper's history differs from ours at lsn {lsn} (fork): not overwriting either side"),
        Fatal::Ahead { keeper, ours } => format!("the keeper has lsn {keeper}, our journal ends at {ours}: our journal is older than the copy"),
        Fatal::Refused(r) => format!("the keeper refused: {r:?}"),
        Fatal::BadAck { lsn } => format!("the keeper acknowledged lsn {lsn}, which we never sent"),
    }
}
