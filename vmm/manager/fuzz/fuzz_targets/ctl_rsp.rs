// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! libFuzzer target (gap 8.1): uno-ctl decoding, structured. `parse` feeds raw bytes and rarely gets
//! deep into a command; here every input starts from a valid request of a random kind (testkit's
//! generator, seeded by the input) and the fuzzer's patches land on its fields, so each command's
//! field checks are fuzzed. Properties:
//! * a valid request parses to itself (encode/parse round trip);
//! * a patched request that is accepted is canonical and keeps the invariants;
//! * a refused one gives a well-formed error response;
//! * a response the client accepts re-encodes to the same bytes (all but the minor version, which a
//!   client may ignore): decode drops nothing it was given.
#![no_main]

#[path = "common/input.rs"]
mod input;

use input::Input;
use libfuzzer_sys::fuzz_target;
use uno_ctl::testkit::{check_request, valid_request, Rng, Shape};
use uno_ctl::{parse, Response, Status, REQ_SIZE, RSP_SIZE};

fuzz_target!(|data: &[u8]| {
    let mut inp = Input::new(data);
    let mut rng = Rng::new(inp.u64());
    let seq = inp.u32();
    let req = valid_request(&mut rng, &Shape::SMALL, seq);
    let mut raw = req.encode();
    assert_eq!(parse(&raw), Ok(req), "a valid request does not parse to itself");
    // the patches: (where, how many bytes, what)
    for _ in 0..inp.u8() % 6 {
        let at = usize::from(inp.u16()) % REQ_SIZE;
        let n = usize::from(inp.u8() % 8) + 1;
        let b = inp.slice(n);
        let n = b.len().min(REQ_SIZE - at);
        raw[at..at + n].copy_from_slice(&b[..n]);
    }
    match parse(&raw) {
        Ok(r) => {
            assert_eq!(r.encode(), raw, "accepted request is not canonical: {r:?}");
            if let Err(why) = check_request(&r) {
                panic!("accepted request breaks an invariant ({why}): {r:?}");
            }
        }
        Err(rej) => {
            assert_ne!(rej.status, Status::Ok);
            let rsp = Response::from_reject(&rej);
            assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
        }
    }
    // a response from the rest of the input (the client's decoder)
    let rest = inp.slice(RSP_SIZE);
    let mut rb = [0u8; RSP_SIZE];
    rb[..rest.len()].copy_from_slice(rest);
    if inp.u8() & 1 == 0 {
        rb[0..4].copy_from_slice(&uno_ctl::RSP_MAGIC.to_le_bytes());
        rb[4..6].copy_from_slice(&uno_ctl::VERSION_MAJOR.to_le_bytes());
    }
    if let Ok(rsp) = Response::decode(&rb) {
        let back = rsp.encode();
        for i in (0..RSP_SIZE).filter(|i| !(6..8).contains(i)) {
            assert_eq!(back[i], rb[i], "decode dropped byte {i} of {rsp:?}");
        }
    }
});
