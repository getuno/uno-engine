// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's time requests (Roughtime): one UDP datagram out to a
//! pinned time server, the first datagram back from exactly there. The fetch PD only carries them —
//! the manager builds the request (its own nonce) and checks the signed answer — so nothing here
//! reads what goes or comes; it only keeps the exchange as narrow as netlog's rule: a server of the
//! image's list at a public address in no deny entry, one answer per request, within its time.

use crate::guard::{DenyNet, v4_public};
use alloc::{vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::udp;
use smoltcp::wire::{IpAddress, IpEndpoint};

/// A request at most, and an answer (RFC 10049 §5: never larger than the request).
pub const DATAGRAM_MAX: usize = 1024;
/// Exchanges in flight at once (each has its UDP socket): a round asks every server once.
pub const ASKS_MAX: usize = 16;
pub const WAIT_MAX_MS: u64 = 10_000;

/// Why an exchange was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not a server of this image's list, or its address is private or denied.
    NotListed,
    /// Empty or over [`DATAGRAM_MAX`], or a wait of 0 or over [`WAIT_MAX_MS`].
    BadArg,
    /// [`ASKS_MAX`] in flight, or no UDP port free.
    Busy,
}

/// How an exchange ended: the answer (`None` — nothing within the time), and the fetcher's clock
/// when the request went to the interface and when the answer came out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeDone {
    pub id: u64,
    pub answer: Option<Vec<u8>>,
    pub sent_ms: u64,
    pub recv_ms: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TimeStats {
    pub asks: u64,
    pub answers: u64,
    pub silent: u64,
    pub refused: u64,
    /// Datagrams on an exchange's port that were not its answer (another source, too large, a
    /// second one).
    pub ignored: u64,
}

struct Ask {
    id: u64,
    h: SocketHandle,
    port: u16,
    to: IpEndpoint,
    sent_ms: u64,
    deadline_ms: u64,
}

pub(crate) struct Datagrams {
    /// (address, port) of the image's time servers: the only places an exchange may go.
    servers: Vec<(Ipv4Addr, u16)>,
    asks: Vec<Ask>,
    done: Vec<TimeDone>,
    pub stats: TimeStats,
}

impl Datagrams {
    pub fn new(servers: Vec<(Ipv4Addr, u16)>) -> Datagrams {
        Datagrams { servers, asks: Vec::new(), done: Vec::new(), stats: TimeStats::default() }
    }

    pub fn allowed(&self, ip: Ipv4Addr, port: u16, deny: &[DenyNet]) -> bool {
        self.servers.contains(&(ip, port)) && v4_public(ip) && !deny.iter().any(|n| n.contains(IpAddr::V4(ip)))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ask(&mut self, id: u64, ip: Ipv4Addr, port: u16, payload: &[u8], wait_ms: u64, now_ms: u64, deny: &[DenyNet], sockets: &mut SocketSet<'static>, pick: &mut dyn FnMut() -> Option<u16>) -> Result<(), Refused> {
        let r = self.try_ask(id, ip, port, payload, wait_ms, now_ms, deny, sockets, pick);
        if r.is_err() {
            self.stats.refused += 1;
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn try_ask(&mut self, id: u64, ip: Ipv4Addr, port: u16, payload: &[u8], wait_ms: u64, now_ms: u64, deny: &[DenyNet], sockets: &mut SocketSet<'static>, pick: &mut dyn FnMut() -> Option<u16>) -> Result<(), Refused> {
        if !self.allowed(ip, port, deny) {
            return Err(Refused::NotListed);
        }
        if payload.is_empty() || payload.len() > DATAGRAM_MAX || wait_ms == 0 || wait_ms > WAIT_MAX_MS {
            return Err(Refused::BadArg);
        }
        if self.asks.len() >= ASKS_MAX {
            return Err(Refused::Busy);
        }
        let local = pick().ok_or(Refused::Busy)?;
        // room for a few datagrams in (only the first from the server counts), one out
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4 * 1536]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; DATAGRAM_MAX]),
        );
        let to = IpEndpoint::new(IpAddress::Ipv4(ip), port);
        if s.bind(local).is_err() || s.send_slice(payload, to).is_err() {
            return Err(Refused::Busy);
        }
        let h = sockets.add(s);
        self.stats.asks += 1;
        self.asks.push(Ask { id, h, port: local, to, sent_ms: now_ms, deadline_ms: now_ms + wait_ms });
        Ok(())
    }

    /// Answers in, exchanges past their time out. After the interface's poll. `free` gets the
    /// local port of each exchange that ended.
    pub fn poll(&mut self, now_ms: u64, sockets: &mut SocketSet<'static>, free: &mut dyn FnMut(u16)) {
        let mut i = 0;
        while i < self.asks.len() {
            let a = &self.asks[i];
            let s = sockets.get_mut::<udp::Socket>(a.h);
            let mut buf = [0u8; 1536];
            let mut answer = None;
            while let Ok((n, meta)) = s.recv_slice(&mut buf) {
                if meta.endpoint != a.to || n == 0 || n > DATAGRAM_MAX || answer.is_some() {
                    self.stats.ignored += 1;
                    continue;
                }
                answer = Some(buf[..n].to_vec());
            }
            if answer.is_none() && now_ms < a.deadline_ms {
                i += 1;
                continue;
            }
            let a = self.asks.swap_remove(i);
            if answer.is_some() {
                self.stats.answers += 1;
            } else {
                self.stats.silent += 1;
            }
            sockets.remove(a.h);
            free(a.port);
            self.done.push(TimeDone { id: a.id, answer, sent_ms: a.sent_ms, recv_ms: now_ms });
        }
    }

    pub fn take(&mut self) -> Option<TimeDone> {
        (!self.done.is_empty()).then(|| self.done.remove(0))
    }

    pub fn next_ms(&self) -> Option<u64> {
        self.asks.iter().map(|a| a.deadline_ms).min()
    }
}
