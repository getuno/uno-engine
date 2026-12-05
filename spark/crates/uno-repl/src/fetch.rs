// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Reading a copy over the link (a new node restoring from the keeper without a file or R2):
//! connect with the link key, FETCH after `from`, write what comes back in the segment format
//! ([`crate::copy`]: the seed, then the records) — one file `uno-foundation-serve` restores from
//! (`FND_RESTORE`) exactly like an exported copy. Nothing is trusted here: the restore verifies
//! the chain and every node signature before it writes anything.

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{format, vec};

use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use sha2::Digest as _;

use crate::chain::{Hash, Lsn};
use crate::frame::Frame;
use crate::link::{self, Event};
use crate::sign::NodePub;

/// What a fetch brought.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// Records written (the seed not counted).
    pub records: u64,
    /// The copy starts from a seed at this LSN (written first), if so.
    pub seed: Option<Lsn>,
    /// Where the keeper's copy ends (its STATE).
    pub last: Lsn,
    pub head: Hash,
    pub bytes: u64,
}

/// Fetches the copy of `stream` after `from` from the keeper at `addr` into `out`. `node_pub`
/// must be the key pinned for the stream. `timeout`: connect, and silence on the link.
pub fn fetch(addr: &str, psk: &[u8; 32], stream: &str, node_pub: &NodePub, from: Lsn, timeout: Duration, out: &mut impl Write) -> io::Result<Fetched> {
    let a = addr.to_socket_addrs()?.next().ok_or_else(|| io::Error::other("no address"))?;
    let s = TcpStream::connect_timeout(&a, timeout)?;
    let _ = s.set_nodelay(true);
    s.set_read_timeout(Some(timeout))?;
    let (mut tx, mut rx, _hello) = link::connect(s, psk)?;
    tx.send_frame(&Frame::Fetch { stream: stream.into(), node_pub: *node_pub, from }.encode())?;
    let mut got = Fetched { records: 0, seed: None, last: 0, head: crate::chain::GENESIS, bytes: 0 };
    let mut seed: Option<(Lsn, Hash, u64, Hash, crate::sign::Sig, Vec<u8>)> = None;
    let mut buf = Vec::new();
    let mut expect: Option<Lsn> = None;
    loop {
        match rx.recv()? {
            Event::Frame(f) => match Frame::decode(&f).map_err(io::Error::other)? {
                Frame::Seed { lsn, hash, total, digest, sig } => {
                    if got.records > 0 || seed.is_some() {
                        return Err(io::Error::other("a seed after the records"));
                    }
                    if total > crate::copy::MAX_SEED {
                        return Err(io::Error::other("seed too large"));
                    }
                    seed = Some((lsn, hash, total, digest, sig, Vec::with_capacity(total as usize)));
                }
                Frame::SeedData { offset, data } => {
                    let Some(s) = seed.as_mut() else { return Err(io::Error::other("seed data without a seed")) };
                    if offset != s.5.len() as u64 || s.5.len() + data.len() > s.2 as usize {
                        return Err(io::Error::other("seed data out of order"));
                    }
                    s.5.extend_from_slice(&data);
                    if s.5.len() as u64 == s.2 {
                        let (lsn, hash, total, digest, sig, snapshot) = seed.take().unwrap();
                        if <[u8; 32]>::from(sha2::Sha256::digest(&snapshot)) != digest {
                            return Err(io::Error::other("the seed's snapshot does not match its digest"));
                        }
                        buf.clear();
                        crate::copy::encode_seed(&mut buf, lsn, &hash, total, &digest, &sig, &snapshot);
                        out.write_all(&buf)?;
                        got.bytes += buf.len() as u64;
                        got.seed = Some(lsn);
                        expect = Some(lsn + 1);
                    }
                }
                Frame::Append { lsn, prev, space, batch, sig } => {
                    if seed.is_some() {
                        return Err(io::Error::other("a record in the middle of the seed"));
                    }
                    if let Some(e) = expect {
                        if lsn != e {
                            return Err(io::Error::other(format!("record lsn {lsn}, expected {e}")));
                        }
                    }
                    expect = Some(lsn + 1);
                    buf.clear();
                    crate::copy::encode(&mut buf, lsn, &prev, &space, &batch, &sig);
                    out.write_all(&buf)?;
                    got.bytes += buf.len() as u64;
                    got.records += 1;
                }
                Frame::State { lsn, hash } => {
                    if seed.is_some() {
                        return Err(io::Error::other("the keeper stopped in the middle of the seed"));
                    }
                    got.last = lsn;
                    got.head = hash;
                    out.flush()?;
                    return Ok(got);
                }
                Frame::Nack { reason, .. } => return Err(io::Error::other(format!("the keeper refused the fetch: {reason:?}"))),
                _ => return Err(io::Error::other("unexpected frame while fetching")),
            },
            Event::Ping(e) => tx.pong(&e)?,
            Event::Pong(_) => {}
            Event::Idle => return Err(io::Error::new(io::ErrorKind::TimedOut, "the keeper went silent while fetching")),
            Event::Closed(_) => return Err(io::Error::other("the keeper closed before the end of the copy (STATE)")),
        }
    }
}
