// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the manager hands back for a request (`cells::answer`: a `K_EDGE_DONE` header and its
//! payload — the app's JSON or postcard head and body) and the response the edge writes from it
//! (`http::response_with`): never a panic, never a header line the app could split.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_bmsg::MsgHdr;
use spark_edge_core::{cells, http};

#[path = "check.rs"]
mod check;

fuzz_target!(|data: &[u8]| {
    if data.len() < 20 {
        return;
    }
    let u = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as u64;
    let payload = &data[20..];
    let mut h = MsgHdr::new(if data[0] & 1 == 0 { spark_bmsg::K_EDGE_DONE } else { u(0) as u32 }, payload.len());
    if data[1] & 1 == 1 {
        h.len = u(4) as u32;
    }
    h.a = u(8) % 300;
    h.b = u(12) % 3;
    h.c = u(16) % (payload.len() as u64 + 2);
    let (status, headers, body) = cells::answer(&h, payload);
    for (keep, head_only) in [(true, false), (false, true)] {
        let r = http::response_with(status, &headers, &body, keep, head_only);
        check::well_formed(&r);
    }
});
