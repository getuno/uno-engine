// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Any bytes on the plain HTTP port (80) over a real TCP connection (smoltcp on both sides, in
//! memory): no panic; what comes back is well-formed; and the edge still redirects the next,
//! valid request (one connection cannot wedge the port).
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "check.rs"]
mod check;

fuzz_target!(|data: &[u8]| {
    let mut c = common::cfg();
    c.http_port = 80;
    let mut w = common::World::new(c);
    let f = w.raw_client_to(80, data.to_vec());
    for _ in 0..300 {
        w.step();
    }
    let got = w.clients[f].got.clone();
    if !got.is_empty() {
        check::well_formed(&got);
    }
    let ok = w.raw_client_to(80, b"GET /x HTTP/1.1\r\nHost: a.spark.test\r\n\r\n".to_vec());
    for _ in 0..300 {
        w.step();
        if w.clients[ok].got.windows(4).any(|x| x == b"\r\n\r\n") {
            break;
        }
    }
    let t = String::from_utf8_lossy(&w.clients[ok].got).into_owned();
    assert!(t.starts_with("HTTP/1.1 301 "), "after the fuzzed connection a valid request got {t:?}; edge {:?}", w.edge.stats);
});
