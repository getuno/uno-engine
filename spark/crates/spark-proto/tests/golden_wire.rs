// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Golden wire-byte tests for `spark-proto` verified against `docs/S1_DESIGN.md` §3–§5
//! and `docs/NET_PHASE2.md` §4 (hand-constructed wire bytes, not encode->decode self-checks).
use spark_proto::{
    decode, encode, frame_len, DecodeError, ErrCode, Frame, HostCall, HostReply, InvokeLimits,
    Outcome, ReqHead, RespHead, Usage, HDR, MAX_FRAME, MAX_PAIRS, PREAMBLE, PROTO_VERSION,
};

#[test]
fn golden_constants_and_err_codes_match_s1_design_sec4() {
    assert_eq!(PROTO_VERSION, 1);
    assert_eq!(HDR, 14); // u32 len + u16 ver + u64 inv (note: S1_DESIGN §3 says 16B with type+flags)
    assert_eq!(&PREAMBLE, b"SPRKSYS\n");
    assert_eq!(MAX_FRAME, 16 * 1024 * 1024);
    assert_eq!(MAX_PAIRS, 256);

    // Exact ABI spark v1 error codes from docs/S1_DESIGN.md §4 (lines 221–222)
    let table = [
        (ErrCode::NotFound, -1),
        (ErrCode::BadArg, -2),
        (ErrCode::Denied, -3),
        (ErrCode::Limit, -4),
        (ErrCode::TooLarge, -5),
        (ErrCode::Timeout, -6),
        (ErrCode::Unavailable, -7),
        (ErrCode::Conflict, -8),
        (ErrCode::Internal, -9),
    ];
    for (err, code) in table {
        assert_eq!(err.code(), code);
        assert_eq!(ErrCode::from_code(code), Some(err));
    }
    assert_eq!(ErrCode::from_code(0), None);
    assert_eq!(ErrCode::from_code(-10), None);
}

#[test]
fn golden_frame_header_and_cancel_bytes() {
    // Wire header: u32 LE len (2 + 8 + payload) | u16 LE ver (1) | u64 LE inv_id | postcard payload.
    // Frame::Cancel is enum variant index 6 (unit variant -> single byte 0x06).
    let raw: [u8; 15] = [
        11, 0, 0, 0, // len = 2 + 8 + 1 = 11
        1, 0, // ver = 1
        0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, // invocation_id = 0x1234_5678
        6, // Frame::Cancel discriminant
    ];
    assert_eq!(frame_len([11, 0, 0, 0]), Ok(15));
    assert_eq!(decode(&raw), Ok((0x1234_5678, Frame::Cancel, 15)));
    assert_eq!(encode(0x1234_5678, &Frame::Cancel), raw);
}

#[test]
fn golden_stats_and_undeploy_and_evict_bytes() {
    // Frame::Stats = variant 17 (unit)
    let raw_stats: [u8; 15] = [11, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 17];
    assert_eq!(decode(&raw_stats), Ok((0, Frame::Stats, 15)));
    assert_eq!(encode(0, &Frame::Stats), raw_stats);

    // Frame::Undeploy { deploy: 42 } = variant 13, varint 42 (0x2a)
    let raw_undeploy: [u8; 16] = [12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13, 42];
    assert_eq!(decode(&raw_undeploy), Ok((0, Frame::Undeploy { deploy: 42 }, 16)));
    assert_eq!(encode(0, &Frame::Undeploy { deploy: 42 }), raw_undeploy);

    // Frame::Evict { deploy: 5 } = variant 20, varint 5
    let raw_evict: [u8; 16] = [12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 5];
    assert_eq!(decode(&raw_evict), Ok((0, Frame::Evict { deploy: 5 }, 16)));
    assert_eq!(encode(0, &Frame::Evict { deploy: 5 }), raw_evict);
}

#[test]
fn golden_log_response_and_hostcall_bytes() {
    // Frame::Log { level: 3, text: b"hi" } = variant 4, level=3, len=2, 'h', 'i'
    let raw_log: [u8; 19] = [
        15, 0, 0, 0, // len = 10 + 5
        1, 0, // ver = 1
        9, 0, 0, 0, 0, 0, 0, 0, // inv = 9
        4, // Frame::Log
        3, // level = 3 (stderr per S1_DESIGN §4)
        2, b'h', b'i', // text
    ];
    assert_eq!(decode(&raw_log), Ok((9, Frame::Log { level: 3, text: b"hi".to_vec() }, 19)));
    assert_eq!(encode(9, &Frame::Log { level: 3, text: b"hi".to_vec() }), raw_log);

    // Frame::Response { head: b"{}", body: b"ok" } = variant 3, len 2 "{}", len 2 "ok"
    let raw_resp: [u8; 21] = [
        17, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 2, b'{', b'}', 2, b'o', b'k',
    ];
    assert_eq!(
        decode(&raw_resp),
        Ok((2, Frame::Response { head: b"{}".to_vec(), body: b"ok".to_vec() }, 21))
    );
    assert_eq!(encode(2, &Frame::Response { head: b"{}".to_vec(), body: b"ok".to_vec() }), raw_resp);

    // Frame::HostCall { call_id: 1, call: HostCall::KvGet { ns: b"n", key: b"k" } }
    // Frame::HostCall = variant 1, call_id=1, HostCall::KvGet = variant 0, ns=[1,'n'], key=[1,'k']
    let raw_hc: [u8; 21] = [
        17, 0, 0, 0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, b'n', 1, b'k',
    ];
    let want_hc = Frame::HostCall { call_id: 1, call: HostCall::KvGet { ns: b"n".to_vec(), key: b"k".to_vec() } };
    assert_eq!(decode(&raw_hc), Ok((7, want_hc.clone(), 21)));
    assert_eq!(encode(7, &want_hc), raw_hc);

    // Frame::HostCallResult { call_id: 1, result: Err(ErrCode::Denied) }
    // Frame::HostCallResult = variant 2, call_id=1, Result::Err=1, ErrCode::Denied=2
    let raw_hcr: [u8; 18] = [14, 0, 0, 0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 2];
    let want_hcr = Frame::HostCallResult { call_id: 1, result: Err(ErrCode::Denied) };
    assert_eq!(decode(&raw_hcr), Ok((7, want_hcr.clone(), 18)));
    assert_eq!(encode(7, &want_hcr), raw_hcr);
}

#[test]
fn golden_done_and_invoke_discriminants_and_decode_errors() {
    // Frame::Done { outcome: Outcome::Ok (0), usage: all zeros (9 varint 0s) }
    let raw_done: [u8; 25] = [
        21, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        5, // Frame::Done
        0, // Outcome::Ok
        0, 0, 0, 0, 0, 0, 0, 0, 0, // 9 fields of Usage = 0
    ];
    assert_eq!(
        decode(&raw_done),
        Ok((1, Frame::Done { outcome: Outcome::Ok, usage: Usage::default() }, 25))
    );

    // DecodeError checks on hand-crafted wire bytes
    assert_eq!(decode(&[]), Err(DecodeError::Short));
    assert_eq!(decode(&[11, 0, 0]), Err(DecodeError::Short));
    assert_eq!(frame_len([9, 0, 0, 0]), Err(DecodeError::Malformed)); // len < 10
    assert_eq!(decode(&[9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]), Err(DecodeError::Malformed));
    let too_big = ((MAX_FRAME as u32) + 1).to_le_bytes();
    assert_eq!(frame_len(too_big), Err(DecodeError::TooBig));
    assert_eq!(decode(&too_big), Err(DecodeError::TooBig));

    // Unsupported version (ver = 2)
    let bad_ver: [u8; 15] = [11, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6];
    assert_eq!(decode(&bad_ver), Err(DecodeError::Version(2)));

    // Truncated payload -> Short
    assert_eq!(decode(&raw_done[..raw_done.len() - 1]), Err(DecodeError::Short));

    // Unknown Frame discriminant (99) -> Malformed
    let bad_tag: [u8; 15] = [11, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99];
    assert_eq!(decode(&bad_tag), Err(DecodeError::Malformed));

    // MAX_PAIRS enforcement: 256 pairs accepted, 257 pairs refused as Malformed
    let ok_pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..MAX_PAIRS).map(|_| (vec![], vec![])).collect();
    let inv_ok = encode(
        1,
        &Frame::Invoke {
            deploy: 1,
            limits: InvokeLimits { cpu_us: 1, wall_us: 2, mem_bytes: 3 },
            seed: [0; 32],
            realtime_ns: 0,
            env: ok_pairs,
            head: vec![],
            body: vec![],
        },
    );
    assert!(decode(&inv_ok).is_ok());

    let too_many: Vec<(Vec<u8>, Vec<u8>)> = (0..MAX_PAIRS + 1).map(|_| (vec![], vec![])).collect();
    let inv_bad = encode(
        1,
        &Frame::Invoke {
            deploy: 1,
            limits: InvokeLimits { cpu_us: 1, wall_us: 2, mem_bytes: 3 },
            seed: [0; 32],
            realtime_ns: 0,
            env: too_many,
            head: vec![],
            body: vec![],
        },
    );
    assert_eq!(decode(&inv_bad), Err(DecodeError::Malformed));

    // Also verify ReqHead/RespHead pair cap
    let bad_req = Frame::HostCall {
        call_id: 1,
        call: HostCall::HttpFetch {
            head: ReqHead {
                method: "GET".into(),
                url: "https://example.invalid/".into(),
                headers: (0..MAX_PAIRS + 1).map(|_| (String::new(), String::new())).collect(),
            },
            body: vec![],
            timeout_ms: None,
        },
    };
    assert_eq!(decode(&encode(1, &bad_req)), Err(DecodeError::Malformed));
    let bad_resp = Frame::HostCallResult {
        call_id: 1,
        result: Ok(HostReply::HttpResp {
            head: RespHead {
                status: 200,
                headers: (0..MAX_PAIRS + 1).map(|_| (String::new(), String::new())).collect(),
            },
            body: vec![],
        }),
    };
    assert_eq!(decode(&encode(1, &bad_resp)), Err(DecodeError::Malformed));
}
