// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean exit IP: the exit address's proxy answers the fetcher's `CONNECT` (https) or its
//! absolute-form request (http) with the fuzzer's bytes. An https request never succeeds without
//! the site's TLS behind a real tunnel; nothing panics; every request ends within its timeout.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_fetch_core::{Opts, Via};
use std::net::Ipv4Addr;
use std::rc::Rc;

#[path = "../../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;
use common::*;

const PROXY: [u8; 4] = [185, 10, 0, 7];
const SITE: [u8; 4] = [104, 16, 0, 9];

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let mode = data[0];
    let a = data[1..].to_vec();
    let mut w = World::new(cfg(vec![]));
    w.name("site.test", SITE);
    w.serve(PROXY, 11000, None, Rc::new(move |_| if mode & 1 == 0 { Reply::Close(a.clone()) } else { Reply::Open(a.clone()) }));
    let opts = Opts { via: Some(Via { addr: Ipv4Addr::from(PROXY), port: 11000, basic: "Basic dXNlcjpwYXNz".into() }), max_body: Some(1 << 12), ..Opts::default() };
    let https = mode & 2 == 0;
    let url = if https { "https://site.test/x" } else { "http://site.test/x" };
    w.start_with(1, "GET", url, &[], b"", 2_000, &opts).unwrap();
    let d = w.wait(1, 3_000);
    if https {
        assert!(d.result.is_err(), "https through a proxy that only says bytes: {:?}", d.result.as_ref().map(|r| r.0.status));
    } else if let Ok((h, b)) = &d.result {
        assert!((100..=999).contains(&h.status) && b.len() <= 1 << 12);
    }
});
