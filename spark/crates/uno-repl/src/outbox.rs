// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The sender's state: the window of unacknowledged batches, the chain head, and what to do
//! on STATE / ACK / NACK. Pure: no I/O, no clock. The transport drives it.
//!
//! Numbering: the sender's journal numbers batches 1, 2, 3, … (dense); the outbox continues from
//! the `(last_lsn, head)` it is opened with — [`crate::chain::fold`] over the local journal.
//!
//! Positions, `acked ≤ floor ≤ last`:
//! - `acked`: the keeper confirmed everything up to here (durable on the copy);
//! - entries `floor+1 ..= last` are retained in order (the window); `cursor` says how many of
//!   them have been sent on the current connection. Normally `floor == acked`;
//! - `acked+1 ..= floor` is the *hole*: batches that are only in the local journal. It appears
//!   when the window overflows under [`Overflow::Detach`] (the oldest entries are dropped: the
//!   journal has them) and is refilled from the journal by a [`Catchup`] after the next STATE;
//! - a new connection starts with `cursor = 0` and waits for STATE before sending, because the
//!   keeper may have less than `acked` (it lost its disk) or more than the sender knows (the
//!   sender was restored from an older journal): both are told apart by the chain hash.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::chain::{GENESIS, Hash, Lsn, batch_hash};
use crate::frame::{Frame, Reason};
use crate::sign::{NodeKey, Sig};

/// One batch retained until acknowledged.
#[derive(Clone, Debug)]
pub struct Entry {
    pub lsn: Lsn,
    pub prev: Hash,
    pub hash: Hash,
    pub space: String,
    pub batch: Vec<u8>,
    pub sig: Sig,
}

impl Entry {
    pub fn frame(&self) -> Frame {
        Frame::Append { lsn: self.lsn, prev: self.prev, space: self.space.clone(), batch: self.batch.clone(), sig: self.sig }
    }
    fn size(&self) -> usize {
        self.space.len() + self.batch.len() + 160
    }
}

/// The sender cannot continue with this keeper; an operator has to look.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fatal {
    /// The keeper's history at `lsn` is not ours.
    Fork { lsn: Lsn },
    /// The keeper has more than we do: our journal is older than the copy.
    Ahead { keeper: Lsn, ours: Lsn },
    /// The keeper refused (its reason), or acknowledged something we never sent.
    Refused(Reason),
    /// An ACK for an LSN we never sent, or past our last.
    BadAck { lsn: Lsn },
}

/// What a STATE or a gap NACK asks the transport to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resume {
    /// Nothing missing before the window: send retained entries (from `cursor`).
    FromWindow,
    /// The keeper has `keeper` (< `floor`): stream `keeper+1 ..= floor` from the local journal
    /// through a [`Catchup`] ([`Outbox::begin_catchup`]), then continue from the window.
    FromJournal { keeper: Lsn, keeper_hash: Hash },
}

/// What [`Outbox::push`] does when the window is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    /// Never full from `push`'s side: the caller checks [`Outbox::has_room`] and waits (strict:
    /// the node does not run ahead of its copy).
    Wait,
    /// Drop the oldest retained entries (the journal has them) and refill from the journal
    /// later (degrade: the node runs on, memory stays bounded, the copy catches up).
    Detach,
}

/// Limits of the window.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    pub max_entries: usize,
    pub max_bytes: usize,
    pub overflow: Overflow,
}

impl Default for Window {
    fn default() -> Window {
        Window { max_entries: 4096, max_bytes: 64 << 20, overflow: Overflow::Wait }
    }
}

pub struct Outbox {
    stream: String,
    key: NodeKey,
    window: Window,
    acked: Lsn,
    acked_hash: Hash,
    /// The LSN before the first retained entry, and its hash.
    floor: Lsn,
    floor_hash: Hash,
    /// `floor+1 ..= last`, in order.
    pending: VecDeque<Entry>,
    bytes: usize,
    cursor: usize,
    head: Hash,
    /// `(lsn, hash)` of catch-up batches sent from the journal and not yet acknowledged.
    catchup: VecDeque<(Lsn, Hash)>,
    /// STATE received on this connection (and any catch-up finished): the window may be sent.
    synced: bool,
}

impl Outbox {
    /// `last` and `head`: the local journal's last LSN and chain head (everything up to it is
    /// taken as acknowledged until the keeper says otherwise).
    pub fn new(stream: &str, key: NodeKey, last: Lsn, head: Hash, window: Window) -> Outbox {
        Outbox { stream: stream.into(), key, window, acked: last, acked_hash: head, floor: last, floor_hash: head, pending: VecDeque::new(), bytes: 0, cursor: 0, head, catchup: VecDeque::new(), synced: false }
    }

    pub fn stream(&self) -> &str {
        &self.stream
    }
    pub fn node_pub(&self) -> crate::sign::NodePub {
        self.key.public()
    }
    pub fn acked(&self) -> Lsn {
        self.acked
    }
    pub fn last(&self) -> Lsn {
        self.floor + self.pending.len() as Lsn
    }
    /// Batches only in the journal (dropped from the window by [`Overflow::Detach`]).
    pub fn hole(&self) -> Lsn {
        self.floor - self.acked
    }
    pub fn head(&self) -> Hash {
        self.head
    }
    pub fn pending(&self) -> usize {
        self.pending.len()
    }
    /// The LSN before the first retained entry (batches up to it are only in the journal or
    /// acknowledged).
    pub fn floor(&self) -> Lsn {
        self.floor
    }
    /// The window may be sent on this connection (STATE seen, no hole before it).
    pub fn is_synced(&self) -> bool {
        self.synced
    }
    pub fn hello(&self) -> Frame {
        Frame::Hello { stream: self.stream.clone(), node_pub: self.key.public() }
    }

    /// Room for one more batch of `len` bytes? Always with [`Overflow::Detach`].
    pub fn has_room(&self, len: usize) -> bool {
        self.window.overflow == Overflow::Detach || self.fits(len)
    }

    fn fits(&self, len: usize) -> bool {
        self.pending.len() < self.window.max_entries && (self.pending.is_empty() || self.bytes + len + 160 <= self.window.max_bytes)
    }

    /// Appends a batch to the window: its LSN. With [`Overflow::Wait`] check
    /// [`Outbox::has_room`] first (the window is the caller's back-pressure; this never refuses);
    /// with [`Overflow::Detach`] a full window drops its oldest entries into the hole.
    pub fn push(&mut self, space: &str, batch: &[u8]) -> Lsn {
        let lsn = self.last() + 1;
        let prev = self.head;
        let hash = batch_hash(&prev, lsn, space, batch);
        let sig = self.key.sign_append(&self.stream, &hash);
        let e = Entry { lsn, prev, hash, space: space.into(), batch: batch.to_vec(), sig };
        if self.window.overflow == Overflow::Detach {
            while !self.pending.is_empty() && !self.fits(batch.len()) {
                self.detach_oldest();
            }
        }
        self.bytes += e.size();
        self.pending.push_back(e);
        self.head = hash;
        lsn
    }

    /// Drops the oldest retained entry: the journal keeps it, a catch-up will resend it.
    fn detach_oldest(&mut self) {
        if let Some(e) = self.pending.pop_front() {
            if self.cursor > 0 {
                // Already sent on this connection: its ACK may still come and must verify.
                self.catchup.push_back((e.lsn, e.hash));
            }
            self.bytes -= e.size();
            self.floor = e.lsn;
            self.floor_hash = e.hash;
            self.cursor = self.cursor.saturating_sub(1);
            // The window can no longer be sent before the hole is filled.
            self.synced = false;
        }
    }

    /// The next retained entry to send on this connection, if STATE allowed sending.
    pub fn next_to_send(&mut self) -> Option<&Entry> {
        if !self.synced || self.cursor >= self.pending.len() {
            return None;
        }
        self.cursor += 1;
        self.pending.get(self.cursor - 1)
    }

    /// The connection is gone: nothing sent on it counts.
    pub fn on_disconnect(&mut self) {
        self.cursor = 0;
        self.synced = false;
        self.catchup.clear();
    }

    fn hash_at(&self, lsn: Lsn) -> Option<Hash> {
        if lsn == self.acked {
            return Some(self.acked_hash);
        }
        if lsn == self.floor {
            return Some(self.floor_hash);
        }
        if lsn > self.floor && lsn <= self.last() {
            return Some(self.pending[(lsn - self.floor - 1) as usize].hash);
        }
        self.catchup.iter().find(|(l, _)| *l == lsn).map(|(_, h)| *h)
    }

    /// The keeper's STATE: where to resume from.
    pub fn on_state(&mut self, lsn: Lsn, hash: Hash) -> Result<Resume, Fatal> {
        self.cursor = 0;
        self.catchup.clear();
        if lsn > self.last() {
            return Err(Fatal::Ahead { keeper: lsn, ours: self.last() });
        }
        if lsn < self.floor {
            // Below the window: the journal has to prove the chain, the catch-up does it. What
            // the keeper has is what it says, not what we remembered (it may have lost its disk).
            self.synced = false;
            if lsn < self.acked {
                self.acked = lsn;
                self.acked_hash = hash;
            }
            return Ok(Resume::FromJournal { keeper: lsn, keeper_hash: hash });
        }
        if self.hash_at(lsn) != Some(hash) {
            return Err(Fatal::Fork { lsn });
        }
        self.advance(lsn);
        self.synced = true;
        Ok(Resume::FromWindow)
    }

    /// Starts the catch-up a [`Resume::FromJournal`] asked for: the caller feeds every journal
    /// batch from 1 to `floor` into [`Catchup::step`] and sends what it returns.
    pub fn begin_catchup(&self, keeper: Lsn, keeper_hash: Hash) -> Catchup {
        Catchup { keeper, keeper_hash, floor: self.floor, floor_hash: self.floor_hash, next: 1, prev: GENESIS, done: false }
    }

    /// [`Outbox::begin_catchup`] from a point of our own chain instead of the genesis: the
    /// local journal is read from `from + 1` on, `from_hash` being our chain hash at `from`
    /// (`from <= keeper`). For journals that no longer hold their first batches (checkpoints)
    /// and to make a catch-up cost the keeper's lag, not the whole journal. The keeper's
    /// `(lsn, hash)` is still checked against our chain before anything above it is sent: at
    /// `from` here when `from == keeper`, else by [`Catchup::step`] on the way.
    pub fn begin_catchup_at(&self, keeper: Lsn, keeper_hash: Hash, from: Lsn, from_hash: Hash) -> Result<Catchup, Fatal> {
        if from > keeper || (from == 0 && from_hash != GENESIS) {
            return Err(Fatal::Fork { lsn: from });
        }
        if from == keeper && from_hash != keeper_hash {
            return Err(Fatal::Fork { lsn: keeper });
        }
        Ok(Catchup { keeper, keeper_hash, floor: self.floor, floor_hash: self.floor_hash, next: from + 1, prev: from_hash, done: false })
    }

    /// One catch-up batch was sent (its ACK will be checked against this hash).
    pub fn on_catchup_sent(&mut self, lsn: Lsn, hash: Hash) {
        self.catchup.push_back((lsn, hash));
    }

    /// The catch-up reached `floor` ([`Catchup::finish`] passed): the window may be sent.
    pub fn on_resynced(&mut self) {
        self.cursor = 0;
        self.synced = true;
    }

    fn advance(&mut self, lsn: Lsn) {
        if lsn <= self.acked {
            return;
        }
        while let Some(&(l, h)) = self.catchup.front() {
            if l > lsn {
                break;
            }
            self.catchup.pop_front();
            self.acked = l;
            self.acked_hash = h;
        }
        if lsn <= self.floor {
            // Inside the hole: confirmed up to a point the journal holds (floor itself has a hash).
            if lsn == self.floor {
                self.acked = lsn;
                self.acked_hash = self.floor_hash;
            } else if self.acked < lsn {
                // Acknowledged at an LSN we have no hash for (checked by the caller): accept it.
                self.acked = lsn;
            }
            return;
        }
        while let Some(e) = self.pending.front() {
            if e.lsn > lsn {
                break;
            }
            let e = self.pending.pop_front().unwrap();
            self.bytes -= e.size();
            self.floor = e.lsn;
            self.floor_hash = e.hash;
            self.cursor = self.cursor.saturating_sub(1);
        }
        self.acked = self.floor;
        self.acked_hash = self.floor_hash;
    }

    /// The keeper's (signature-checked) ACK.
    pub fn on_ack(&mut self, lsn: Lsn, hash: Hash) -> Result<(), Fatal> {
        if lsn < self.acked {
            return Ok(()); // an old cumulative ACK, nothing new
        }
        match self.hash_at(lsn) {
            None => Err(Fatal::BadAck { lsn }),
            Some(h) if h != hash => Err(Fatal::Fork { lsn }),
            Some(_) => {
                self.advance(lsn);
                Ok(())
            }
        }
    }

    pub fn on_nack(&mut self, expected: Lsn, hash: Hash, reason: Reason) -> Result<Resume, Fatal> {
        if reason.is_final() {
            return Err(Fatal::Refused(reason));
        }
        // A gap: the keeper has `expected - 1` with `hash`.
        self.on_state(expected.saturating_sub(1), if expected <= 1 { GENESIS } else { hash })
    }

}

/// A catch-up in progress: the journal, batch by batch from 1, recomputing the chain; batches
/// above the keeper's position are returned as entries to send. The keeper's `(lsn, hash)` is
/// checked against the journal on the way (a mismatch is a [`Fatal::Fork`]), and the chain at
/// `floor` must meet the window ([`Catchup::finish`]). Streams: nothing is kept but 32 bytes.
pub struct Catchup {
    keeper: Lsn,
    keeper_hash: Hash,
    floor: Lsn,
    floor_hash: Hash,
    next: Lsn,
    prev: Hash,
    done: bool,
}

impl Catchup {
    /// The LSN to read next from the journal (`None`: finished, call [`Catchup::finish`]).
    pub fn wanted(&self) -> Option<Lsn> {
        (!self.done && self.next <= self.floor).then_some(self.next)
    }
    pub fn floor(&self) -> Lsn {
        self.floor
    }
    /// How far the journal has been read.
    pub fn position(&self) -> Lsn {
        self.next - 1
    }
    /// `(lsn, hash)` of the last batch read: where the keeper stands once it has taken what
    /// this catch-up sent (a further catch-up continues from here).
    pub fn head(&self) -> (Lsn, Hash) {
        (self.next - 1, self.prev)
    }

    /// Feeds journal batch [`Catchup::wanted`]. `Some(entry)`: send it (and tell the outbox
    /// with [`Outbox::on_catchup_sent`]).
    pub fn step(&mut self, key: &NodeKey, stream: &str, space: &str, batch: &[u8]) -> Result<Option<Entry>, Fatal> {
        let lsn = self.next;
        if self.done || lsn > self.floor {
            return Err(Fatal::Fork { lsn });
        }
        let prev = self.prev;
        let hash = batch_hash(&prev, lsn, space, batch);
        if lsn == self.keeper && hash != self.keeper_hash {
            return Err(Fatal::Fork { lsn });
        }
        self.prev = hash;
        self.next = lsn + 1;
        if lsn <= self.keeper {
            return Ok(None);
        }
        let sig = key.sign_append(stream, &hash);
        Ok(Some(Entry { lsn, prev, hash, space: space.into(), batch: batch.to_vec(), sig }))
    }

    /// The journal ended (or `wanted` is `None`): the chain must have reached `floor`.
    pub fn finish(&mut self) -> Result<(), Fatal> {
        self.done = true;
        if self.keeper == 0 && self.keeper_hash != GENESIS {
            return Err(Fatal::Fork { lsn: 0 });
        }
        if self.next != self.floor + 1 {
            return Err(Fatal::Fork { lsn: self.next });
        }
        if self.prev != self.floor_hash {
            return Err(Fatal::Fork { lsn: self.floor });
        }
        Ok(())
    }
}
