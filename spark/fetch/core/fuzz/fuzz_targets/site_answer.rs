// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A site on the fake internet (../tests/common) answers the fetcher's request with the fuzzer's
//! bytes — closing, keeping the connection open, or resetting: the request always ends within its
//! timeout, never with more body than allowed, nothing panics.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::rc::Rc;

#[path = "../../tests/common/mod.rs"]
#[allow(dead_code)]
mod common;
use common::*;

const WEB: [u8; 4] = [93, 184, 216, 34];

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let mode = data[0];
    let answer = data[1..].to_vec();
    let mut w = World::new(cfg(vec![]));
    w.name("evil.test", WEB);
    let a = answer.clone();
    w.serve(WEB, 80, None, Rc::new(move |_| match mode & 3 {
        0 => Reply::Close(a.clone()),
        1 => Reply::Open(a.clone()),
        2 => Reply::CloseNoNotify(a.clone()),
        _ => Reply::Reset,
    }));
    let method = if mode & 4 == 4 { "HEAD" } else { "GET" };
    let max = 1 << 12;
    let opts = spark_fetch_core::Opts { max_body: Some(max), ..Default::default() };
    w.start_with(1, method, "http://evil.test/x", &[], b"", 2_000, &opts).unwrap();
    let d = w.wait(1, 3_000);
    if let Ok((h, b)) = &d.result {
        assert!((100..=999).contains(&h.status));
        assert!(b.len() <= max, "body {} over {max}", b.len());
        assert!(method != "HEAD" || b.is_empty());
    }
});
