// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The request head parser (`http::parse`, `parse_head`) and the answer of the plain HTTP port
//! (`to_https`): no panic on any bytes; a parsed request's redirect is one well-formed response
//! whose `location` is `https://<host>/…` and cannot carry a second header; a chunked body after a
//! chunked head (`http::Chunked`) is read without a panic and never past its bound.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_edge_core::http::{self, Parse};

#[path = "check.rs"]
mod check;

fuzz_target!(|data: &[u8]| {
    for p in [http::parse(data), http::parse_head(data)] {
        if let Parse::Ok(h) = p {
            assert!(h.head_len <= data.len());
            let r = http::to_https(&h);
            let end = check::well_formed(&r);
            let head = String::from_utf8_lossy(&r[..end]).to_ascii_lowercase();
            assert!(head.starts_with("http/1.1 301 ") || head.starts_with("http/1.1 308 "));
            assert_eq!(head.matches("\r\nlocation: ").count() <= 1, true);
            if let Some(l) = head.split("\r\nlocation: ").nth(1) {
                assert!(l.starts_with("https://"), "{l}");
            }
            if h.chunked {
                let mut body = Vec::new();
                let (n, _) = http::Chunked::new(http::BODY_MAX).feed(&data[h.head_len..], &mut body, usize::MAX);
                assert!(n <= data.len() - h.head_len && body.len() <= http::BODY_MAX);
            }
        }
    }
});
