// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A site's answer as the fetcher parses it (`http::RespParser`), in pieces cut where the fuzzer
//! says: never a panic, never more body than allowed, what it holds bounded (the body's limit plus
//! the head's, a chunk line's and a piece), a finished answer has a real status.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_fetch_core::http::{Progress, RespParser, HEAD_MAX};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let max = usize::from(u16::from_le_bytes([data[0], data[1]])) % 4096;
    let head_req = data[2] & 1 == 1;
    let cut = usize::from(data[3]).max(1);
    let mut p = RespParser::new(max, head_req);
    let mut done = false;
    for piece in data[4..].chunks(cut) {
        match p.feed(piece) {
            Ok(Progress::Done) => {
                done = true;
                break;
            }
            Ok(_) => {}
            Err(_) => return,
        }
        assert!(p.body_len() <= max + HEAD_MAX + 4096 + cut, "holds {} (max {max})", p.body_len());
    }
    if !done {
        match p.eof(data[2] & 2 == 2) {
            Ok(Progress::Done) => done = true,
            _ => return,
        }
    }
    if done {
        let (h, b) = p.take();
        assert!((100..=999).contains(&h.status), "status {}", h.status);
        assert!(b.len() <= max);
        assert!(!head_req || b.is_empty(), "a body for HEAD");
        for (k, v) in &h.headers {
            assert!(!k.contains(['\r', '\n', '\0']) && !v.contains(['\r', '\n', '\0']), "{k:?}: {v:?}");
        }
    }
});
