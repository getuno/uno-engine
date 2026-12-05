// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Any bytes as the plaintext of a TLS connection to 443 (the request a client sends after the
//! handshake): no panic; every answer is well-formed; and a valid request on a new connection
//! is still answered.
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/common/mod.rs"]
mod common;
#[path = "check.rs"]
mod check;

fuzz_target!(|data: &[u8]| {
    let mut w = common::World::new(common::cfg());
    let f = w.tls_client("app.spark.test", vec![data.to_vec()]);
    for _ in 0..400 {
        w.step();
    }
    // the first answer's head (bodies are not parsed: they hold anything)
    if let Some(t) = w.clients[f].tls.as_ref() {
        if t.plain_in.windows(4).any(|x| x == b"\r\n\r\n") {
            check::well_formed(&t.plain_in);
        }
    }
    let ok = w.tls_client("app.spark.test", vec![common::get("app.spark.test", "/ok")]);
    w.run_until(1000, |w| common::answers(&w.clients[ok].tls.as_ref().unwrap().plain_in) == 1);
});
