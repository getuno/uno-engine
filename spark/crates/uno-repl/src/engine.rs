// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The sender without threads or sockets: a state machine fed bytes and time, for a place with
//! neither — the guardian PD, where the connection to the keeper is a tunnel of `K_REPL`
//! segments through the broker and the gateway (docs/DATA_LINK.md §5.2 (2)). The same wire as
//! [`crate::replicator`] (Noise NNpsk0 records of spark-link, repl frames `u32 LE` length +
//! bytes in `REC_DATA`, pings), the same window ([`Outbox`]), the same answers to the keeper's
//! STATE/ACK/NACK, the same seed path; what the threads did with blocking calls this does with
//! [`Engine::poll`], which returns what it needs from its owner next.
//!
//! The owner's loop: on any event (bytes from the keeper, a closed tunnel, a new batch, the
//! clock) call [`Engine::on_bytes`] / [`Engine::on_closed`] / [`Engine::push`], then
//! `while let Some(need) = engine.poll(now) { answer it }`, then drain [`Engine::take_output`]
//! into the tunnel (`Out::Data` are bytes for the current connection, `Out::Close` ends it — the
//! next `Need::Connect` starts another one; segments of an older connection are ignored by the
//! owner). [`Engine::next_deadline`] says when a quiet owner should call `poll` again (pings,
//! the retry after a break, the STATE/seed timeouts); without a timer of its own the owner polls
//! on its next event, which is what the guardian PD does (the keeper pings too).
//!
//! `Failed` is final, as in the replicator: a fork, a key mismatch, a keeper ahead of us, a
//! refused stream or seed — nothing is overwritten on either side; the owner reports it and an
//! operator decides.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use sha2::Digest as _;
use spark_link::{Initiator, MSG2_LEN, MAX_DATA, REC_CLOSE, REC_DATA, REC_PING, REC_PONG, RecordBuf, Session};

use crate::chain::{Hash, Lsn};
use crate::frame::{Frame, MAX_BATCH};
use crate::outbox::{Catchup, Fatal, Outbox, Resume, Window};
use crate::sign::{NodeKey, NodePub, verify_ack};

/// The largest repl frame on the wire (as `link::MAX_FRAME`).
pub const MAX_FRAME: usize = MAX_BATCH + 4096;
/// A SEEDDATA piece.
pub const SEED_PIECE: usize = 1 << 20;
/// `poll` stops encoding window frames once this much output waits to be taken.
pub const OUT_HIGH: usize = 2 << 20;
/// Frames per `poll` from the window (as the replicator's send loop).
const FRAMES_PER_POLL: usize = 64;

pub struct Config {
    pub psk: [u8; 32],
    pub key: NodeKey,
    pub keeper_pub: NodePub,
    pub stream: String,
    pub window: Window,
    /// Silence on the link before a ping; twice that with nothing at all = the link is dead.
    /// Also how long the handshake and STATE may take.
    pub read_timeout_ms: u64,
    pub backoff_max_ms: u64,
    /// How long the keeper may take to make a seed durable.
    pub seed_timeout_ms: u64,
    /// Re-seed a keeper the window cannot catch up (the owner answers `Need::Seed`); off: fail.
    pub seeds: bool,
}

impl Config {
    pub fn new(psk: [u8; 32], key: NodeKey, keeper_pub: NodePub, stream: &str) -> Config {
        Config { psk, key, keeper_pub, stream: stream.into(), window: Window::default(), read_timeout_ms: 10_000, backoff_max_ms: 2_000, seed_timeout_ms: 120_000, seeds: true }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Connecting,
    Synced,
    Failed(String),
}

/// What the engine needs from its owner to go on (answer, then `poll` again).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Need {
    /// Open a connection to the keeper and call [`Engine::connect`] with 32 random bytes.
    Connect,
    /// Where a catch-up may start reading the local journal (see `replicator::Anchor`): answer
    /// with [`Engine::give_anchor`] — `Some((lsn, hash))` with `lsn <= keeper`, a point of our
    /// chain from which the journal holds every later batch; `None` when it does not reach back.
    Anchor { keeper: Lsn },
    /// Batch `lsn` of the local journal, for a catch-up: [`Engine::give_batch`] (`None`: not
    /// readable now — the connection is dropped and the catch-up restarts after the next STATE).
    Batch(Lsn),
    /// A snapshot to re-seed the keeper with (see `replicator::Seeder`): [`Engine::give_seed`],
    /// or [`Engine::give_seed_stream`] when the owner hands the snapshot over in pieces.
    Seed,
    /// The next piece of a streamed seed ([`Engine::give_seed_stream`]): up to `max` bytes at
    /// `offset` of the snapshot as of `lsn`, answered with [`Engine::give_seed_data`]. Asked only
    /// while little output waits to be taken, so the engine never holds more than a piece or two.
    SeedData { lsn: Lsn, offset: u64, max: usize },
}

/// Output for the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Data(Vec<u8>),
    Close,
}

enum Phase {
    /// msg1 sent, gathering msg2.
    Handshake { got: usize, msg2: [u8; MSG2_LEN] },
    /// HELLO sent, waiting for STATE (or a NACK).
    AwaitState,
    /// STATE seen: the owner's anchor decides between the window, the journal and a seed.
    NeedAnchor { lsn: Lsn, hash: Hash },
    /// The journal cannot catch the keeper up: the owner's snapshot.
    NeedSeed { keeper: Lsn },
    /// SEED + SEEDDATA sent, waiting for the keeper's ACK of the seed.
    Seeding { lsn: Lsn, hash: Hash, deadline: u64 },
    Streaming,
}

struct Conn {
    phase: Phase,
    init: Option<Initiator>,
    sess: Option<Session>,
    rec: RecordBuf,
    plain: Vec<u8>,
    off: usize,
    since: u64,
    last_rx: u64,
    idle_pings: u32,
    ping_seq: u64,
    /// A catch-up from the journal in progress (`Streaming`).
    catchup: Option<Catchup>,
    /// Where the catch-up may read from (after the anchor or a seed).
    anchor: Option<(Lsn, Hash)>,
    /// A seed being sent: its SEEDDATA pieces are sealed one at a time as the output is taken.
    seed_out: Option<SeedOut>,
    /// The keeper said it takes MARK frames ([`crate::frame::CAP_MARKS`]).
    takes_marks: bool,
}

enum SeedOut {
    /// The snapshot held whole `(snapshot, offset)` ([`Engine::give_seed_owned`]): held once, not
    /// again as sealed records.
    Bytes(Vec<u8>, usize),
    /// The snapshot streamed by the owner ([`Engine::give_seed_stream`]): never held. `hasher`
    /// runs over what was sent: the last piece goes out only if the whole matches `digest`, so a
    /// keeper never gets a complete seed that is not the one signed (it would refuse it for good).
    Stream { lsn: Lsn, total: u64, sent: u64, digest: Hash, hasher: sha2::Sha256 },
}

pub struct Engine {
    cfg: Config,
    outbox: Outbox,
    status: Status,
    conn: Option<Conn>,
    retry_at: u64,
    backoff_ms: u64,
    out: Vec<u8>,
    close: bool,
    connects: u64,
    seeds: u64,
    /// The newest checkpoint mark not sent yet ([`Engine::set_mark`]): `(lsn, hash, total, digest)`.
    mark: Option<(Lsn, Hash, u64, Hash)>,
    marks: u64,
    /// The last reason a connection was dropped (diagnostics).
    last_error: Option<String>,
}

impl Engine {
    /// `last`, `head`: the local journal's last LSN and chain head.
    pub fn new(cfg: Config, last: Lsn, head: Hash) -> Engine {
        let outbox = Outbox::new(&cfg.stream, cfg.key.clone(), last, head, cfg.window);
        Engine { cfg, outbox, status: Status::Connecting, conn: None, retry_at: 0, backoff_ms: 100, out: Vec::new(), close: false, connects: 0, seeds: 0, mark: None, marks: 0, last_error: None }
    }

    /// The keeper on the present connection takes checkpoint marks (docs/M6.md, M6b): worth
    /// hashing the view of a checkpoint for ([`Engine::set_mark`]).
    pub fn takes_marks(&self) -> bool {
        self.conn.as_ref().is_some_and(|c| c.takes_marks)
    }

    /// A checkpoint of the local journal as of chain `(lsn, hash)`: its view is `total` bytes
    /// with SHA-256 `digest`. Sent as a MARK once the keeper has acknowledged `lsn`, if it takes
    /// marks; a newer one replaces one not sent yet.
    pub fn set_mark(&mut self, lsn: Lsn, hash: Hash, total: u64, digest: Hash) {
        if self.mark.is_none_or(|m| m.0 < lsn) {
            self.mark = Some((lsn, hash, total, digest));
        }
    }

    /// MARK frames sent so far.
    pub fn marks(&self) -> u64 {
        self.marks
    }

    /// `Streaming`: the mark goes once the keeper holds everything up to it (it has acknowledged
    /// `lsn`, so the records are in its copy when the MARK arrives).
    fn send_mark(&mut self) {
        let Some((lsn, hash, total, digest)) = self.mark else { return };
        if !self.takes_marks() {
            self.mark = None; // this keeper does not take them: nothing to keep for it
            return;
        }
        if self.outbox.acked() < lsn {
            return;
        }
        self.mark = None;
        let sig = self.cfg.key.sign_seed(&self.cfg.stream, lsn, &hash, total, &digest);
        let f = Frame::Mark { lsn, hash, total, digest, sig }.encode();
        self.send_frame(&f);
        self.marks += 1;
    }

    pub fn status(&self) -> &Status {
        &self.status
    }
    pub fn is_failed(&self) -> bool {
        matches!(self.status, Status::Failed(_))
    }
    pub fn is_synced(&self) -> bool {
        self.status == Status::Synced
    }
    pub fn is_connected(&self) -> bool {
        self.conn.is_some()
    }
    pub fn acked(&self) -> Lsn {
        self.outbox.acked()
    }
    pub fn last(&self) -> Lsn {
        self.outbox.last()
    }
    pub fn head(&self) -> Hash {
        self.outbox.head()
    }
    pub fn hole(&self) -> Lsn {
        self.outbox.hole()
    }
    pub fn pending(&self) -> usize {
        self.outbox.pending()
    }
    pub fn connects(&self) -> u64 {
        self.connects
    }
    pub fn seeds(&self) -> u64 {
        self.seeds
    }
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
    pub fn stream(&self) -> &str {
        &self.cfg.stream
    }

    /// Room in the window for a batch of `len` bytes (check before writing the local journal).
    pub fn has_room(&self, len: usize) -> bool {
        !self.is_failed() && self.outbox.has_room(len)
    }

    /// Hands one batch to the window: its LSN. Never refuses (see [`Engine::has_room`]).
    pub fn push(&mut self, space: &str, batch: &[u8]) -> Lsn {
        self.outbox.push(space, batch)
    }

    /// When a quiet owner should `poll` again (`None`: nothing timed is pending — failed, or
    /// idle with no connection wanted).
    pub fn next_deadline(&self) -> Option<u64> {
        if self.is_failed() {
            return None;
        }
        let Some(c) = &self.conn else { return Some(self.retry_at) };
        let rt = self.cfg.read_timeout_ms;
        let ping = c.last_rx + rt * (c.idle_pings as u64 + 1);
        Some(match &c.phase {
            Phase::Handshake { .. } | Phase::AwaitState => c.since + rt,
            Phase::Seeding { deadline, .. } => (*deadline).min(ping),
            _ => ping,
        })
    }

    /// Bytes for the tunnel, at most `max` at a time; then `Out::Close` once when the current
    /// connection is to be ended. `None`: nothing to send.
    pub fn take_output(&mut self, max: usize) -> Option<Out> {
        if self.out.is_empty() {
            self.seed_piece();
        }
        if !self.out.is_empty() {
            let n = self.out.len().min(max.max(1));
            let data = self.out.drain(..n).collect();
            return Some(Out::Data(data));
        }
        if self.close {
            self.close = false;
            return Some(Out::Close);
        }
        None
    }

    /// Drives the machine: timeouts, the window, what the owner must supply next.
    pub fn poll(&mut self, now: u64) -> Option<Need> {
        if self.is_failed() {
            return None;
        }
        if self.conn.is_none() {
            // Nothing to send while there is no connection: the window waits. A retry after the backoff.
            return (now >= self.retry_at && !self.close).then_some(Need::Connect);
        }
        let rt = self.cfg.read_timeout_ms;
        let c = self.conn.as_mut().unwrap();
        match &c.phase {
            Phase::Handshake { .. } => {
                if now.saturating_sub(c.since) >= rt {
                    self.drop_conn(now, "the copy keeper did not answer the handshake (wrong link key, or not a keeper)");
                }
                None
            }
            Phase::AwaitState => {
                if now.saturating_sub(c.since) >= rt {
                    self.drop_conn(now, "no STATE from the keeper");
                }
                None
            }
            Phase::NeedAnchor { lsn, .. } => Some(Need::Anchor { keeper: *lsn }),
            Phase::NeedSeed { .. } => Some(Need::Seed),
            Phase::Seeding { deadline, .. } => {
                if now >= *deadline {
                    self.drop_conn(now, "the keeper did not confirm the seed in time");
                    return None;
                }
                self.keepalive(now);
                let c = self.conn.as_ref()?;
                match &c.seed_out {
                    Some(SeedOut::Stream { lsn, total, sent, .. }) if self.out.len() < SEED_PIECE => {
                        Some(Need::SeedData { lsn: *lsn, offset: *sent, max: (*total - *sent).min(SEED_PIECE as u64) as usize })
                    }
                    _ => None,
                }
            }
            Phase::Streaming => {
                self.keepalive(now);
                if self.conn.is_none() {
                    return None;
                }
                self.send_mark();
                self.stream_step(now)
            }
        }
    }

    /// Answers `Need::Connect`: a new connection, msg1 goes to the output.
    pub fn connect(&mut self, now: u64, ephemeral: [u8; 32]) {
        if self.conn.is_some() || self.is_failed() {
            return;
        }
        match Initiator::new(&self.cfg.psk, ephemeral) {
            Ok((init, msg1)) => {
                self.out.extend_from_slice(&msg1);
                self.connects += 1;
                self.conn = Some(Conn { phase: Phase::Handshake { got: 0, msg2: [0; MSG2_LEN] }, init: Some(init), sess: None, rec: RecordBuf::new(), plain: Vec::new(), off: 0, since: now, last_rx: now, idle_pings: 0, ping_seq: 0, catchup: None, anchor: None, seed_out: None, takes_marks: false });
            }
            Err(_) => {
                // Only a weak ephemeral (all zeros) fails here: try again later with other bytes.
                self.retry_at = now + self.backoff_ms;
            }
        }
    }

    /// Bytes from the keeper on the current connection.
    pub fn on_bytes(&mut self, now: u64, mut data: &[u8]) {
        while !data.is_empty() {
            let Some(c) = self.conn.as_mut() else { return };
            c.last_rx = now;
            c.idle_pings = 0;
            if let Phase::Handshake { got, msg2 } = &mut c.phase {
                let n = (MSG2_LEN - *got).min(data.len());
                msg2[*got..*got + n].copy_from_slice(&data[..n]);
                *got += n;
                data = &data[n..];
                if *got < MSG2_LEN {
                    return;
                }
                let msg2 = *msg2;
                let init = c.init.take().unwrap();
                match init.finish(&msg2) {
                    Ok((sess, hello)) => {
                        c.takes_marks = hello[crate::frame::HELLO_CAPS] & crate::frame::CAP_MARKS != 0;
                        c.sess = Some(sess);
                        c.phase = Phase::AwaitState;
                        c.since = now;
                        let hello = self.outbox.hello().encode();
                        self.send_frame(&hello);
                    }
                    Err(_) => {
                        self.drop_conn(now, "the keeper's handshake did not verify (wrong link key?)");
                        return;
                    }
                }
                continue;
            }
            // Records.
            let used = match c.rec.push(data) {
                Ok(n) => n,
                Err(_) => {
                    self.drop_conn(now, "a malformed record from the keeper");
                    return;
                }
            };
            data = &data[used..];
            if c.rec.want() != 0 {
                continue;
            }
            let Some(body) = c.rec.body() else { continue };
            let opened = c.sess.as_mut().unwrap().open(body).map(|(k, d)| (k, d.to_vec()));
            c.rec.clear();
            match opened {
                Err(_) => {
                    self.drop_conn(now, "a record from the keeper did not authenticate");
                    return;
                }
                Ok((REC_DATA, d)) => {
                    if c.off == c.plain.len() {
                        c.plain.clear();
                        c.off = 0;
                    }
                    c.plain.extend_from_slice(&d);
                    while let Some(f) = match self.take_frame() {
                        Ok(f) => f,
                        Err(e) => {
                            self.drop_conn(now, e);
                            return;
                        }
                    } {
                        self.on_frame(now, &f);
                        if self.conn.is_none() {
                            return;
                        }
                    }
                }
                Ok((REC_PING, d)) => {
                    let mut echo = [0u8; 8];
                    let n = d.len().min(8);
                    echo[..n].copy_from_slice(&d[..n]);
                    self.send_record(REC_PONG, &echo);
                }
                Ok((REC_PONG, _)) => {}
                Ok((REC_CLOSE, _)) => {
                    self.drop_conn(now, "the keeper closed the link");
                    self.close = false; // it is closed already
                    return;
                }
                Ok(_) => {} // a kind from a newer peer: ignored
            }
        }
    }

    /// The tunnel closed from the keeper's side (or the owner lost it).
    pub fn on_closed(&mut self, now: u64) {
        if self.conn.is_some() {
            self.drop_conn(now, "the link closed");
            self.close = false;
        }
    }

    /// Answers `Need::Anchor`.
    pub fn give_anchor(&mut self, now: u64, anchor: Option<(Lsn, Hash)>) {
        let Some(c) = self.conn.as_mut() else { return };
        let Phase::NeedAnchor { lsn, hash } = c.phase else { return };
        if anchor.is_none() && lsn < self.outbox.floor() {
            if !self.cfg.seeds {
                self.fail(format!("the keeper has lsn {lsn}, but the local journal no longer holds the batches after it (checkpointed): the copy cannot be caught up from this node; re-seed the keeper"));
                return;
            }
            c.phase = Phase::NeedSeed { keeper: lsn };
            return;
        }
        c.anchor = anchor;
        self.after_state(now, lsn, hash);
    }

    /// Answers `Need::Seed`: `(lsn, hash, snapshot)` as of a chain point from which the window
    /// (or the journal, via the anchor) holds every later batch; `None`: nothing to seed with.
    pub fn give_seed(&mut self, now: u64, seed: Option<(Lsn, Hash, &[u8])>) {
        self.give_seed_owned(now, seed.map(|(l, h, b)| (l, h, b.to_vec())));
    }

    /// [`Engine::give_seed`] taking the snapshot: it is kept until its last SEEDDATA piece is
    /// taken ([`Engine::take_output`]), never sealed whole into the output.
    pub fn give_seed_owned(&mut self, now: u64, seed: Option<(Lsn, Hash, Vec<u8>)>) {
        let Some(c) = self.conn.as_mut() else { return };
        let Phase::NeedSeed { keeper } = c.phase else { return };
        let Some((lsn, hash, snapshot)) = seed else {
            self.fail(format!("the keeper has lsn {keeper}, the local journal no longer holds the batches after it and there is no snapshot to re-seed it with"));
            return;
        };
        if lsn <= keeper {
            self.fail(format!("the keeper has lsn {keeper}, our newest snapshot is as of lsn {lsn}: cannot re-seed it from this node"));
            return;
        }
        let digest: Hash = sha2::Sha256::digest(&snapshot).into();
        let total = snapshot.len() as u64;
        let sig = self.cfg.key.sign_seed(&self.cfg.stream, lsn, &hash, total, &digest);
        let seed = Frame::Seed { lsn, hash, total, digest, sig }.encode();
        self.send_frame(&seed);
        let Some(c) = self.conn.as_mut() else { return };
        c.seed_out = Some(SeedOut::Bytes(snapshot, 0));
        c.phase = Phase::Seeding { lsn, hash, deadline: now + self.cfg.seed_timeout_ms };
    }

    /// Answers `Need::Seed` without the snapshot: `(lsn, hash, total, digest)` — its chain point,
    /// length and SHA-256. The SEED frame goes out now; the bytes are asked for piece by piece
    /// (`Need::SeedData`) as the output drains, so neither the owner nor the engine holds the
    /// snapshot (the guardian PD reads it back from its journal: review 11.11, HIGH-1 (d)). The
    /// keeper sees the same frames as from [`Engine::give_seed`]. The seed's timeout runs from the
    /// last piece handed over, not from the SEED: a large snapshot takes the tunnel's time.
    pub fn give_seed_stream(&mut self, now: u64, seed: Option<(Lsn, Hash, u64, Hash)>) {
        let Some(c) = self.conn.as_mut() else { return };
        let Phase::NeedSeed { keeper } = c.phase else { return };
        let Some((lsn, hash, total, digest)) = seed else {
            self.fail(format!("the keeper has lsn {keeper}, the local journal no longer holds the batches after it and there is no snapshot to re-seed it with"));
            return;
        };
        if lsn <= keeper {
            self.fail(format!("the keeper has lsn {keeper}, our newest snapshot is as of lsn {lsn}: cannot re-seed it from this node"));
            return;
        }
        let sig = self.cfg.key.sign_seed(&self.cfg.stream, lsn, &hash, total, &digest);
        let seed = Frame::Seed { lsn, hash, total, digest, sig }.encode();
        self.send_frame(&seed);
        if total == 0 {
            // an empty snapshot is one empty piece (the keeper finishes a seed on its last piece)
            let piece = Frame::SeedData { offset: 0, data: Vec::new() }.encode();
            self.send_frame(&piece);
        }
        let Some(c) = self.conn.as_mut() else { return };
        c.seed_out = (total > 0).then(|| SeedOut::Stream { lsn, total, sent: 0, digest, hasher: sha2::Sha256::new() });
        c.phase = Phase::Seeding { lsn, hash, deadline: now + self.cfg.seed_timeout_ms };
    }

    /// Answers `Need::SeedData { lsn, offset, .. }`: the snapshot's bytes at `offset` (any number
    /// of them, at least one). `None`, an empty piece, bytes past the end or a snapshot that does
    /// not match its digest: the snapshot cannot be had (the journal no longer holds that
    /// checkpoint) — the connection is dropped, nothing is final: after the next STATE the keeper
    /// is seeded again, from a fresh snapshot.
    pub fn give_seed_data(&mut self, now: u64, lsn: Lsn, offset: u64, data: Option<&[u8]>) {
        let timeout = self.cfg.seed_timeout_ms;
        let Some(c) = self.conn.as_mut() else { return };
        let Some(SeedOut::Stream { lsn: l, total, sent, digest, hasher }) = c.seed_out.as_mut() else { return };
        if *l != lsn || *sent != offset {
            return; // an answer to a need of another seed or another offset
        }
        let Some(data) = data.filter(|d| !d.is_empty() && d.len() as u64 <= *total - *sent) else {
            self.drop_conn(now, &format!("the seed's snapshot (lsn {lsn}) is no longer readable at offset {offset}; seeding again from a fresh one"));
            return;
        };
        hasher.update(data);
        *sent += data.len() as u64;
        if *sent == *total {
            let ok = <[u8; 32]>::from(hasher.clone().finalize()) == *digest;
            c.seed_out = None;
            if !ok {
                self.drop_conn(now, &format!("the seed's snapshot (lsn {lsn}) read back does not match its digest; seeding again from a fresh one"));
                return;
            }
        }
        if let Phase::Seeding { deadline, .. } = &mut c.phase {
            *deadline = now + timeout;
        }
        let piece = Frame::SeedData { offset, data: data.to_vec() }.encode();
        self.send_frame(&piece);
    }

    /// The next SEEDDATA piece of the seed being sent into the output (an empty snapshot is one
    /// empty piece).
    fn seed_piece(&mut self) {
        let Some(c) = self.conn.as_mut() else { return };
        let Some(SeedOut::Bytes(snapshot, offset)) = c.seed_out.as_mut() else { return };
        let start = *offset;
        let end = (start + SEED_PIECE).min(snapshot.len());
        let piece = Frame::SeedData { offset: start as u64, data: snapshot[start..end].to_vec() }.encode();
        *offset = end;
        if end >= snapshot.len() {
            c.seed_out = None;
        }
        self.send_frame(&piece);
    }

    /// Answers `Need::Batch(lsn)`.
    pub fn give_batch(&mut self, now: u64, lsn: Lsn, batch: Option<(&str, &[u8])>) {
        let Some(c) = self.conn.as_mut() else { return };
        let Some(mut cu) = c.catchup.take() else { return };
        if cu.wanted() != Some(lsn) {
            c.catchup = Some(cu);
            return;
        }
        let Some((space, batch)) = batch else {
            c.catchup = Some(cu);
            self.drop_conn(now, &format!("batch {lsn} is not readable from the local journal"));
            return;
        };
        match cu.step(&self.cfg.key, &self.cfg.stream, space, batch) {
            Ok(Some(e)) => {
                self.outbox.on_catchup_sent(e.lsn, e.hash);
                let f = e.frame().encode();
                self.send_frame(&f);
                self.conn.as_mut().unwrap().catchup = Some(cu);
            }
            Ok(None) => c.catchup = Some(cu),
            Err(f) => self.fail(fatal_text(&f)),
        }
    }

    // ---- internals ----

    fn after_state(&mut self, now: u64, lsn: Lsn, hash: Hash) {
        let anchor = self.conn.as_ref().unwrap().anchor;
        match self.outbox.on_state(lsn, hash) {
            Err(f) => self.fail(fatal_text(&f)),
            Ok(Resume::FromWindow) => self.synced(now),
            Ok(Resume::FromJournal { keeper, keeper_hash }) => {
                let Some((from, from_hash)) = anchor else {
                    self.fail(format!("the keeper has lsn {keeper}, but the local journal no longer holds the batches after it (checkpointed): the copy cannot be caught up from this node; re-seed the keeper"));
                    return;
                };
                match self.outbox.begin_catchup_at(keeper, keeper_hash, from, from_hash) {
                    Ok(c) => {
                        self.conn.as_mut().unwrap().catchup = Some(c);
                        self.synced(now);
                    }
                    Err(f) => self.fail(fatal_text(&f)),
                }
            }
        }
    }

    fn synced(&mut self, now: u64) {
        let c = self.conn.as_mut().unwrap();
        c.phase = Phase::Streaming;
        c.last_rx = now;
        self.status = Status::Synced;
        self.backoff_ms = 100;
    }

    /// `Streaming`: the catch-up first (one batch per answer), then the window.
    fn stream_step(&mut self, now: u64) -> Option<Need> {
        let c = self.conn.as_mut().unwrap();
        if let Some(cu) = c.catchup.as_mut() {
            if let Some(l) = cu.wanted() {
                return Some(Need::Batch(l));
            }
            let mut cu = c.catchup.take().unwrap();
            match cu.finish() {
                Ok(()) if self.outbox.floor() > cu.floor() => {
                    // The window overflowed meanwhile: more of it is only in the journal.
                    let (k, h) = cu.head();
                    match self.outbox.begin_catchup_at(k, h, k, h) {
                        Ok(c2) => {
                            c.catchup = Some(c2);
                            return self.stream_step(now);
                        }
                        Err(f) => {
                            self.fail(fatal_text(&f));
                            return None;
                        }
                    }
                }
                Ok(()) => self.outbox.on_resynced(),
                Err(f) => {
                    self.fail(fatal_text(&f));
                    return None;
                }
            }
        }
        if !self.outbox.is_synced() {
            // The window overflowed (`Overflow::Detach`) while the keeper lagged: a hole opened
            // before the window. A new STATE starts its catch-up.
            self.drop_conn(now, "the window overflowed while the keeper lagged; resyncing from the journal");
            return None;
        }
        let mut n = 0;
        while self.out.len() < OUT_HIGH && n < FRAMES_PER_POLL {
            let Some(e) = self.outbox.next_to_send() else { break };
            let f = e.frame().encode();
            self.send_frame(&f);
            n += 1;
        }
        None
    }

    fn keepalive(&mut self, now: u64) {
        let rt = self.cfg.read_timeout_ms;
        let c = self.conn.as_mut().unwrap();
        if now.saturating_sub(c.last_rx) < rt * (c.idle_pings as u64 + 1) {
            return;
        }
        if c.idle_pings >= 1 {
            self.drop_conn(now, "the keeper stopped answering");
            return;
        }
        c.idle_pings += 1;
        c.ping_seq += 1;
        let seq = c.ping_seq.to_le_bytes();
        self.send_record(REC_PING, &seq);
    }

    fn on_frame(&mut self, now: u64, bytes: &[u8]) {
        let frame = match Frame::decode(bytes) {
            Ok(f) => f,
            Err(e) => {
                self.drop_conn(now, &format!("a bad frame from the keeper: {e}"));
                return;
            }
        };
        let c = self.conn.as_mut().unwrap();
        match (&c.phase, frame) {
            (Phase::AwaitState, Frame::State { lsn, hash }) => c.phase = Phase::NeedAnchor { lsn, hash },
            (Phase::AwaitState, Frame::Nack { reason, .. }) => self.fail(format!("the keeper refused the stream: {reason:?}")),
            (Phase::AwaitState, _) => self.drop_conn(now, "expected STATE"),
            (Phase::Seeding { lsn, hash, .. }, Frame::Ack { lsn: l, hash: h, sig }) => {
                let (lsn, hash) = (*lsn, *hash);
                if !verify_ack(&self.cfg.keeper_pub, &self.cfg.stream, l, &h, &sig) {
                    self.drop_conn(now, "an ACK with a bad keeper signature (wrong keeper key?)");
                    return;
                }
                if l != lsn || h != hash {
                    self.drop_conn(now, &format!("the keeper acknowledged lsn {l} instead of the seed (lsn {lsn})"));
                    return;
                }
                self.seeds += 1;
                c.anchor = Some((lsn, hash));
                self.after_state(now, lsn, hash);
            }
            (Phase::Seeding { lsn, .. }, Frame::Nack { reason, .. }) => {
                let lsn = *lsn;
                self.fail(format!("the keeper refused the seed (lsn {lsn}): {reason:?}"));
            }
            (Phase::Seeding { .. }, _) => self.drop_conn(now, "expected the seed's ACK"),
            (Phase::Streaming, Frame::Ack { lsn, hash, sig }) => {
                if !verify_ack(&self.cfg.keeper_pub, &self.cfg.stream, lsn, &hash, &sig) {
                    self.fail("an ACK with a bad keeper signature (wrong keeper key?)".into());
                    return;
                }
                if let Err(f) = self.outbox.on_ack(lsn, hash) {
                    self.fail(fatal_text(&f));
                }
            }
            (Phase::Streaming, Frame::Nack { expected, hash, reason }) => match self.outbox.on_nack(expected, hash, reason) {
                Err(f) => self.fail(fatal_text(&f)),
                // Simplest correct path: reconnect, STATE tells where to resume.
                Ok(_) => self.drop_conn(now, &format!("keeper: gap, it expects lsn {expected}; reconnecting")),
            },
            _ => {} // frames the sender does not take (HELLO, APPEND, …) and anything in a phase that expects none
        }
    }

    fn take_frame(&mut self) -> Result<Option<Vec<u8>>, &'static str> {
        let c = self.conn.as_mut().unwrap();
        let avail = &c.plain[c.off..];
        if avail.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes(avail[..4].try_into().unwrap()) as usize;
        if len > MAX_FRAME {
            return Err("repl frame too large");
        }
        if avail.len() < 4 + len {
            return Ok(None);
        }
        let f = avail[4..4 + len].to_vec();
        c.off += 4 + len;
        Ok(Some(f))
    }

    /// One frame: length-prefixed, in as many records as it takes.
    fn send_frame(&mut self, frame: &[u8]) {
        let Some(c) = self.conn.as_mut() else { return };
        let Some(sess) = c.sess.as_mut() else { return };
        let mut prefixed = Vec::with_capacity(4 + frame.len());
        prefixed.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        prefixed.extend_from_slice(frame);
        for piece in prefixed.chunks(MAX_DATA) {
            if sess.seal(REC_DATA, piece, &mut self.out).is_err() {
                self.fail("the link's record counter is used up".into());
                return;
            }
        }
    }

    fn send_record(&mut self, kind: u8, data: &[u8]) {
        let Some(c) = self.conn.as_mut() else { return };
        let Some(sess) = c.sess.as_mut() else { return };
        if sess.seal(kind, data, &mut self.out).is_err() {
            self.fail("the link's record counter is used up".into());
        }
    }

    /// Ends the connection (the owner closes the tunnel), retry after the backoff.
    fn drop_conn(&mut self, now: u64, why: &str) {
        if self.conn.take().is_some() {
            self.out.clear();
            self.close = true;
            self.outbox.on_disconnect();
            if self.status == Status::Synced {
                self.status = Status::Connecting;
            }
            self.retry_at = now + self.backoff_ms;
            self.backoff_ms = (self.backoff_ms * 2).min(self.cfg.backoff_max_ms.max(100));
            self.last_error = Some(why.into());
        }
    }

    fn fail(&mut self, why: String) {
        if self.conn.take().is_some() {
            self.out.clear();
            self.close = true;
            self.outbox.on_disconnect();
        }
        self.last_error = Some(why.clone());
        self.status = Status::Failed(why);
    }
}

pub fn fatal_text(f: &Fatal) -> String {
    match f {
        Fatal::Fork { lsn } => format!("the keeper's history differs from ours at lsn {lsn} (fork): not overwriting either side"),
        Fatal::Ahead { keeper, ours } => format!("the keeper has lsn {keeper}, our journal ends at {ours}: our journal is older than the copy"),
        Fatal::Refused(r) => format!("the keeper refused: {r:?}"),
        Fatal::BadAck { lsn } => format!("the keeper acknowledged lsn {lsn}, which we never sent"),
    }
}
