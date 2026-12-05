// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge's network device: IPv4 packets in two queues. The PD fills `rx` from netlog's ring and
//! empties `tx` into the other one (netlog/pktring.h); the tests connect two of these by hand.
//!
//! Path MTU: smoltcp sends every packet with "don't fragment" and does not act on ICMP
//! "fragmentation needed" (netlog does not pass ICMP on either). A client behind a link narrower
//! than 1500 bytes that still announces MSS 1460 (a tunnel in the middle) would never get a full
//! segment — the page hangs. So the edge sends its packets fragmentable: DF cleared, and with it a
//! per-packet IP identification (RFC 6864: a fragmentable datagram needs a unique one; smoltcp
//! leaves it 0), starting from the edge's random seed. A router on a narrow path fragments
//! instead of dropping; the client reassembles.

use alloc::{collections::VecDeque, vec, vec::Vec};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

/// An IPv4 packet that fits one Ethernet frame (PKR_MAX_PKT).
pub const MTU: usize = 1500;

pub struct Queues {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
    /// packets that may wait in `tx`; beyond that the stack is told the device is busy
    pub tx_max: usize,
    /// the IP identification of the next packet sent (see the module's note)
    pub ip_id: u16,
}

impl Queues {
    pub fn new(tx_max: usize) -> Self {
        Queues { rx: VecDeque::new(), tx: VecDeque::new(), tx_max, ip_id: 1 }
    }
}

/// An outgoing IPv4 packet made fragmentable: DF cleared, identification `id`, the header's
/// checksum again. Anything that is not an IPv4 header with DF set is left as it is.
pub fn fragmentable(p: &mut [u8], id: u16) {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if ihl < 20 || p.len() < ihl || p[6] & 0x40 == 0 {
        return;
    }
    p[6] &= !0x40;
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[10] = 0;
    p[11] = 0;
    let mut sum: u32 = 0;
    for w in p[..ihl].chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut VecDeque<Vec<u8>>, &'a mut u16);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        fragmentable(&mut b, *self.1);
        *self.1 = self.1.wrapping_add(1);
        self.0.push_back(b);
        r
    }
}

impl Device for Queues {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _t: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= self.tx_max {
            return None; // an answer could not go out: leave the packet for the next round
        }
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx, &mut self.ip_id)))
    }

    fn transmit(&mut self, _t: Instant) -> Option<Tx<'_>> {
        if self.tx.len() >= self.tx_max {
            return None;
        }
        Some(Tx(&mut self.tx, &mut self.ip_id))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::Ipv4Packet;

    #[test]
    fn an_outgoing_packet_is_made_fragmentable_with_a_valid_header() {
        // a 40-byte IPv4/TCP packet with DF, id 0, a correct checksum (as smoltcp emits it)
        let mut p = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        p.resize(40, 0);
        Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
        fragmentable(&mut p, 0xbeef);
        let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
        assert!(!ip.dont_frag() && !ip.more_frags() && ip.frag_offset() == 0);
        assert_eq!(ip.ident(), 0xbeef);
        assert!(ip.verify_checksum());
        // not IPv4, too short, already fragmentable: untouched
        for mut q in [vec![0x60u8; 40], vec![0x45u8; 10], { let mut q = p.clone(); q[4] = 7; q }] {
            let before = q.clone();
            fragmentable(&mut q, 1);
            assert_eq!(q, before);
        }
    }
}
