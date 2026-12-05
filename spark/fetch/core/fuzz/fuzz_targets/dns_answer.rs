// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A resolver's answer (`dns::parse_answer`): never a panic; an answer is for our name only.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_fetch_core::dns::{parse_answer, query_packet, Answer, Parsed};

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let id = u16::from_le_bytes([data[0], data[1]]);
    let names = ["a.fetch.test", "example.com", "x.y.z.w.v.u.t.s.r.q.p.o.n.m.l.k"];
    let name = names[usize::from(id) % names.len()];
    // half the time the fuzz bytes ride on a real query's header and question (the parser goes deeper)
    let p = if data.len() > 2 && data[2] & 1 == 1 {
        let mut q = query_packet(id, name).unwrap();
        q[2] |= 0x80; // a response
        q.extend_from_slice(&data[3..]);
        q
    } else {
        data[2..].to_vec()
    };
    if let Parsed::Answer(Answer::Addrs(a), _) = parse_answer(&p, id, name) {
        assert!(!a.is_empty(), "an empty address list taken as an answer");
    }
    // never an answer to another query's id, nor to another name
    if p.len() >= 2 && u16::from_be_bytes([p[0], p[1]]) == id {
        assert!(matches!(parse_answer(&p, id.wrapping_add(1), name), Parsed::NotOurs));
    }
    if data[2] & 1 == 1 {
        let other = if name == "example.com" { "example.org" } else { "example.com" };
        assert!(!matches!(parse_answer(&p, id, other), Parsed::Answer(Answer::Addrs(_), _)), "an address for a name not asked");
    }
});
