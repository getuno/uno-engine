// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! libFuzzer target: the request parser and the response decoder on arbitrary bytes.
//! Same properties as uno-ctl/tests/fuzz_parse.rs. First real run 30.10.2026 (docs/VERIFICATION_MAP.md, fuzz).
#![no_main]

use libfuzzer_sys::fuzz_target;
use uno_ctl::testkit::check_request;
use uno_ctl::{parse, Response, Status};

fuzz_target!(|data: &[u8]| {
    match parse(data) {
        Ok(req) => {
            // accepted => canonical and internally consistent
            assert_eq!(&req.encode()[..], data);
            check_request(&req).unwrap();
        }
        Err(rej) => {
            assert_ne!(rej.status, Status::Ok);
            let rsp = Response::from_reject(&rej);
            assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
        }
    }
    if let Ok(rsp) = Response::decode(data) {
        assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
    }
});
