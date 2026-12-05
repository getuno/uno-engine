// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Pseudo-random fuzzing of the parser on stable Rust, fixed seeds (reproducible).
//!
//! Properties, for every input:
//! * `parse` returns (no panic, no overflow — the test profile has overflow checks on);
//! * an accepted request is canonical (`encode` gives back the input bytes) and satisfies the
//!   context-free invariants (`vcpu_online <= vcpu_possible`, `mem_max <= mem_possible`, ...);
//! * a refused request yields a well-formed error response.
//!
//! `M1_FUZZ_SCALE=<k>` multiplies the number of inputs (default 1: 13 million).

use uno_ctl::testkit::{check_request, mutate, valid_request, Rng, Shape};
use uno_ctl::*;

fn scaled(n: u64) -> u64 {
    let k = std::env::var("M1_FUZZ_SCALE").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
    n * k.max(1)
}

/// Feed one input to the parser and check the properties. `true` if it was accepted.
fn check_one(raw: &[u8]) -> bool {
    match parse(raw) {
        Ok(req) => {
            assert_eq!(&req.encode()[..], raw, "accepted input is not canonical: {req:?}");
            if let Err(why) = check_request(&req) {
                panic!("accepted request breaks an invariant ({why}): {req:?}");
            }
            true
        }
        Err(rej) => {
            assert_ne!(rej.status, Status::Ok);
            let rsp = Response::from_reject(&rej);
            let back = Response::decode(&rsp.encode()).expect("error response decodes");
            assert_eq!((back.status, back.seq, back.opcode, back.body), (rej.status, rej.seq, rej.opcode, Body::None));
            false
        }
    }
}

#[test]
fn fuzz_random_bytes() {
    let mut rng = Rng::new(0x5EED_0001);
    let n = scaled(3_000_000);
    let mut accepted = 0u64;
    let mut buf = [0u8; REQ_SIZE];
    for i in 0..n {
        rng.fill(&mut buf);
        if i % 4 != 0 {
            // give most inputs a valid prefix, or nothing past the magic check is ever reached
            buf[0..4].copy_from_slice(b"UCTL");
            buf[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
            buf[12..14].copy_from_slice(&rng.pick(Opcode::ALL).wire().to_le_bytes());
            if i % 4 == 2 {
                // ... and a mostly empty payload, so that simple commands get through
                buf[14..16].fill(0);
                let from = 32 + rng.below(REQ_CMD_SIZE as u64 - 32) as usize;
                buf[from..].fill(0);
                if rng.chance(1, 2) {
                    buf[24..32].fill(0);
                }
            }
        }
        accepted += u64::from(check_one(&buf));
    }
    println!("fuzz_random_bytes: {n} inputs, {accepted} accepted");
    assert!(accepted > 0, "no random input was ever accepted: the generator is too blind");
}

#[test]
fn fuzz_mutated_valid_requests() {
    let mut rng = Rng::new(0x5EED_0002);
    let n = scaled(8_000_000);
    let shape = Shape { ids: 1 << 40, rings: 1 << 20, mem_chunks: 1 << 19, vcpus: 64, tenants: u64::MAX - 1 };
    let (mut accepted, mut intact) = (0u64, 0u64);
    for i in 0..n {
        let req = valid_request(&mut rng, &shape, i as u32);
        let mut raw = req.encode();
        if i % 8 == 0 {
            // the generator's output must itself be valid
            intact += 1;
            assert_eq!(parse(&raw), Ok(req), "generated request refused");
            check_request(&req).unwrap();
            continue;
        }
        mutate(&mut rng, &mut raw);
        accepted += u64::from(check_one(&raw));
    }
    let mutated = n - intact;
    println!("fuzz_mutated_valid_requests: {intact} intact (all accepted), {mutated} mutated, {accepted} of them accepted");
    assert!(accepted > mutated / 50 && accepted < mutated, "mutations must land on both sides of the checks");
}

#[test]
fn fuzz_truncated_requests() {
    let mut rng = Rng::new(0x5EED_0003);
    let n = scaled(1_000_000);
    let mut buf = [0u8; 2 * REQ_SIZE];
    for i in 0..n {
        if i % 2 == 0 {
            rng.fill(&mut buf);
        } else {
            let req = valid_request(&mut rng, &Shape::SMALL, i as u32);
            buf[..REQ_SIZE].copy_from_slice(&req.encode());
        }
        let len = rng.below(2 * REQ_SIZE as u64 + 1) as usize;
        if len == REQ_SIZE {
            continue;
        }
        let rej = parse(&buf[..len]).expect_err("wrong length accepted");
        assert_eq!((rej.status, rej.detail), (Status::BadLength, len as u32));
    }
    println!("fuzz_truncated_requests: {n} inputs, none accepted");
}

#[test]
fn fuzz_response_decoder() {
    let mut rng = Rng::new(0x5EED_0004);
    let n = scaled(1_000_000);
    let mut accepted = 0u64;
    let mut buf = [0u8; RSP_SIZE];
    for i in 0..n {
        rng.fill(&mut buf);
        if i % 4 != 0 {
            buf[0..4].copy_from_slice(b"UCTR");
            buf[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
            buf[12..14].copy_from_slice(&(rng.below(3) as u16).to_le_bytes());
            buf[14..16].copy_from_slice(&rng.pick(Opcode::ALL).wire().to_le_bytes());
            buf[22..24].copy_from_slice(&(rng.below(2) as u16).to_le_bytes());
            if i % 4 == 2 {
                let from = 32 + rng.below(224) as usize;
                buf[from..].fill(0);
            }
        }
        if let Ok(rsp) = Response::decode(&buf) {
            accepted += 1;
            assert_eq!(Response::decode(&rsp.encode()), Ok(rsp));
        }
    }
    println!("fuzz_response_decoder: {n} inputs, {accepted} accepted");
    assert!(accepted > 0);
}
