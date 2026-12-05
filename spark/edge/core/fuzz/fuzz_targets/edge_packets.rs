// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Raw IPv4 packets from the network straight into the edge (`dev.rx`, as netlog hands them
//! over): no panic, nothing unbounded; and afterwards a normal HTTPS request is answered.
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/common/mod.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let mut c = common::cfg();
    c.http_port = 80;
    let mut w = common::World::new(c);
    // packets: a 2-byte length, then that many bytes; to the edge's address mostly
    let mut at = 0;
    let mut n = 0;
    while at + 2 <= data.len() && n < 256 {
        let len = (u16::from_le_bytes([data[at], data[at + 1]]) as usize % 1600).min(data.len() - at - 2);
        let mut p = data[at + 2..at + 2 + len].to_vec();
        if p.len() >= 20 && p[0] & 1 == 0 {
            p[0] = 0x45;
            p[16..20].copy_from_slice(&common::EDGE_IP);
        }
        w.edge.dev.rx.push_back(p);
        at += 2 + len;
        n += 1;
        if n % 16 == 0 {
            w.step();
        }
    }
    for _ in 0..50 {
        w.step();
    }
    assert!(w.edge.dev.tx.len() <= 4096);
    let ok = w.tls_client("app.spark.test", vec![common::get("app.spark.test", "/ok")]);
    w.run_until(1000, |w| common::answers(&w.clients[ok].tls.as_ref().unwrap().plain_in) == 1);
});
