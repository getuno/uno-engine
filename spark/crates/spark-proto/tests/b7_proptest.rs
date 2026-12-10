// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Property-based tests for Border B7 (`crates/spark-proto`):
//!   - Frame wire codec (`frame_len`, `encode`, `decode`): length bounds, version rejection,
//!     totality and determinism on arbitrary hostile bytes up to 4 KiB, round-trip + trailing
//!     bytes, back-to-back stream decoding, and prefix truncation -> `DecodeError::Short`.
//!   - Anti-OOM bounded sequence deserializers (`MAX_PAIRS`, `EDGE_LOG_LINES`, `SYNC_HELD_MAX`):
//!     lists over the bound and forged huge varint counts (e.g. 1_000_000_000) are refused
//!     before allocation.
//!   - JSON-bomb guards (`json::json_cost`, `json::json_cost_for`, `json::json_depth`):
//!     totality / no overflow on arbitrary bytes up to 8 KiB, monotonicity in `value_size`,
//!     exact nesting depth matching `serde_json::Value` even with brackets and escaped quotes
//!     inside strings, and strict lower bounds on bomb shapes (objects, arrays, escaped strings).
//!   - `cont::Assembly` & `cont::pieces`: bound preservation and state cleanup under arbitrary
//!     hostile part sequences, plus round-trip for any message and part size.
//!   - `has_cap` whole-word matching and `request_bearer` totality / extraction.
//!
//! Written in precondition -> call -> invariant style so each property maps directly to Kani.

use proptest::prelude::*;
use serde_json::Value;
use spark_proto::cell::CellIn;
use spark_proto::cont::{pieces, Assembly, Push};
use spark_proto::json::{json_cost, json_cost_for, json_depth};
use spark_proto::{
    decode, encode, frame_len, has_cap, head_from_bytes, head_to_bytes, request_bearer,
    DecodeError, EdgeLog, EdgeUse, Frame, HostCall, HostReply, InvokeLimits, Outcome, ReqHead,
    RespHead, Usage, EDGE_LOG_LINES, HDR, MAX_FRAME, MAX_PAIRS, PROTO_VERSION, SYNC_HELD_MAX,
};

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Encode a `u64` as postcard's unsigned LEB128 varint (used to craft forged huge length prefixes).
fn postcard_varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
    out
}

/// True nesting depth of a parsed `serde_json::Value` (counts `[` and `{` containers).
fn value_depth(v: &Value) -> usize {
    match v {
        Value::Array(xs) => 1 + xs.iter().map(value_depth).max().unwrap_or(0),
        Value::Object(m) => 1 + m.values().map(value_depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Strategy for ASCII strings that deliberately contain JSON brackets, quotes, and backslashes.
fn arb_tricky_json_str() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(b"abc012{}[]\",\\:\t\n ".to_vec()),
        0..=24,
    )
    .prop_map(|v| String::from_utf8(v).unwrap())
}

/// Strategy for recursive valid `serde_json::Value` trees (up to depth 6, bounded leaves).
fn arb_json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-1000i64..=1000i64).prop_map(|n| Value::from(n)),
        arb_tricky_json_str().prop_map(Value::String),
    ];
    leaf.prop_recursive(6, 48, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=4).prop_map(Value::Array),
            prop::collection::vec((arb_tricky_json_str(), inner), 0..=4).prop_map(|kvs| {
                let mut m = serde_json::Map::new();
                for (k, v) in kvs {
                    m.insert(k, v);
                }
                Value::Object(m)
            }),
        ]
    })
}

/// Strategy for a small ASCII string.
fn arb_small_str() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789-_/:.".to_vec()), 0..=16)
        .prop_map(|v| String::from_utf8(v).unwrap())
}

/// Strategy for a list of small header pairs.
fn arb_headers() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::vec((arb_small_str(), arb_small_str()), 0..=8)
}

/// Strategy for a variety of `Frame` variants covering control, invoke, host calls, and telemetry.
fn arb_frame() -> impl Strategy<Value = Frame> {
    let req_head = (arb_small_str(), arb_small_str(), arb_headers())
        .prop_map(|(method, url, headers)| ReqHead { method, url, headers });
    let resp_head = (any::<u16>(), arb_headers())
        .prop_map(|(status, headers)| RespHead { status, headers });

    prop_oneof![
        (prop::collection::vec(any::<u8>(), 0..=32), any::<u32>())
            .prop_map(|(system, max_cells)| Frame::Hello { system, max_cells }),
        Just(Frame::Stats),
        Just(Frame::Cancel),
        (any::<u64>(), prop::collection::vec(any::<u8>(), 0..=32), prop::collection::vec(any::<u8>(), 0..=64))
            .prop_map(|(deploy, head, body)| Frame::Invoke {
                deploy,
                limits: InvokeLimits { cpu_us: 50_000, wall_us: 1_000_000, mem_bytes: 64 << 20 },
                seed: [0x42; 32],
                realtime_ns: 1_700_000_000_000_000_000,
                env: vec![(b"K".to_vec(), b"V".to_vec())],
                head,
                body,
            }),
        (any::<u32>(), req_head, prop::collection::vec(any::<u8>(), 0..=32))
            .prop_map(|(call_id, head, body)| Frame::HostCall {
                call_id,
                call: HostCall::HttpFetch { head, body, timeout_ms: Some(500) },
            }),
        (any::<u32>(), resp_head, prop::collection::vec(any::<u8>(), 0..=32))
            .prop_map(|(call_id, head, body)| Frame::HostCallResult {
                call_id,
                result: Ok(HostReply::HttpResp { head, body }),
            }),
        (any::<u64>(), any::<u64>()).prop_map(|(cpu_us, wall_us)| Frame::Done {
            outcome: Outcome::Ok,
            usage: Usage {
                cpu_us,
                wall_us,
                mem_peak_bytes: 1024,
                hostcalls: 1,
                ..Usage::default()
            },
        }),
        prop::collection::vec(any::<u8>(), 0..=32).prop_map(|text| Frame::Error { text }),
        (any::<u64>(), arb_small_str(), arb_small_str(), prop::collection::vec((any::<u8>(), arb_small_str()), 0..=6))
            .prop_map(|(deploy, method, path, lines)| Frame::EdgeUsageReply {
                items: vec![EdgeUse { deploy, calls: 1, ok: 1, ..EdgeUse::default() }],
                logs: vec![EdgeLog {
                    deploy,
                    at_ns: 12345,
                    method,
                    path,
                    outcome: Outcome::Ok,
                    status: 200,
                    wall_us: 500,
                    cpu_us: 100,
                    lines,
                    trap: None,
                }],
                logs_dropped: 0,
            }),
    ]
}

// ---------------------------------------------------------------------------
// 1. Frame wire framing (`frame_len`, `encode`, `decode`)
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(512))]

    /// `frame_len` boundary invariants across all `u32` lengths.
    #[test]
    fn prop_frame_len_bounds(raw in any::<u32>()) {
        let res = frame_len(raw.to_le_bytes());
        let len = raw as usize;
        if len > MAX_FRAME {
            prop_assert_eq!(res, Err(DecodeError::TooBig));
        } else if len < 10 {
            prop_assert_eq!(res, Err(DecodeError::Malformed));
        } else {
            prop_assert_eq!(res, Ok(4 + len));
        }
    }

    /// `decode` never panics and is deterministic on any hostile bytes up to 4 KiB
    /// (both pure random bytes and valid-header + arbitrary postcard payload).
    #[test]
    fn prop_decode_never_panics_and_respects_header_rules(
        raw in prop_oneof![
            2 => prop::collection::vec(any::<u8>(), 0..=4096),
            3 => (any::<u16>(), any::<u64>(), prop::collection::vec(any::<u8>(), 0..=512))
                .prop_map(|(ver, id, payload)| {
                    let mut b = Vec::with_capacity(HDR + payload.len());
                    b.extend_from_slice(&((10 + payload.len()) as u32).to_le_bytes());
                    b.extend_from_slice(&ver.to_le_bytes());
                    b.extend_from_slice(&id.to_le_bytes());
                    b.extend_from_slice(&payload);
                    b
                }),
        ],
    ) {
        let r1 = decode(&raw);
        let r2 = decode(&raw);
        prop_assert_eq!(&r1, &r2, "decode must be deterministic");

        if raw.len() < 4 {
            prop_assert_eq!(r1, Err(DecodeError::Short));
            return Ok(());
        }
        let len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if len > MAX_FRAME {
            prop_assert_eq!(r1, Err(DecodeError::TooBig));
        } else if len < 10 {
            prop_assert_eq!(r1, Err(DecodeError::Malformed));
        } else if raw.len() < 4 + len {
            prop_assert_eq!(r1, Err(DecodeError::Short));
        } else {
            let ver = u16::from_le_bytes([raw[4], raw[5]]);
            if ver != PROTO_VERSION {
                prop_assert_eq!(r1, Err(DecodeError::Version(ver)));
            } else if let Ok((_id, _frame, used)) = r1 {
                prop_assert_eq!(used, 4 + len);
                prop_assert!(used >= HDR && used <= raw.len());
            }
        }
    }

    /// `encode` / `decode` round-trip, trailing-byte preservation, and every truncated prefix -> `Short`.
    #[test]
    fn prop_encode_decode_roundtrip_and_truncation(
        id in any::<u64>(),
        frame in arb_frame(),
        trailing in prop::collection::vec(any::<u8>(), 0..=32),
        cut in any::<usize>(),
    ) {
        let wire = encode(id, &frame);
        prop_assert!(wire.len() >= HDR);
        prop_assert_eq!(frame_len([wire[0], wire[1], wire[2], wire[3]]), Ok(wire.len()));

        let mut with_tail = wire.clone();
        with_tail.extend_from_slice(&trailing);
        let (dec_id, dec_frame, used) = decode(&with_tail).expect("encoded frame must decode");
        prop_assert_eq!(dec_id, id);
        prop_assert_eq!(dec_frame, frame);
        prop_assert_eq!(used, wire.len());

        // Any strict prefix of `wire` must return `DecodeError::Short`.
        let short_len = cut % wire.len();
        prop_assert_eq!(decode(&wire[..short_len]), Err(DecodeError::Short));
    }

    /// Back-to-back encoded frames decode sequentially to the exact end of the buffer.
    #[test]
    fn prop_encode_decode_stream_back_to_back(
        items in prop::collection::vec((any::<u64>(), arb_frame()), 1..=8),
    ) {
        let mut buf = Vec::new();
        for (id, f) in &items {
            buf.extend_from_slice(&encode(*id, f));
        }
        let mut off = 0usize;
        for (want_id, want_f) in &items {
            let (id, f, used) = decode(&buf[off..]).expect("stream frame must decode");
            prop_assert_eq!(id, *want_id);
            prop_assert_eq!(&f, want_f);
            off += used;
        }
        prop_assert_eq!(off, buf.len());
        prop_assert_eq!(decode(&buf[off..]), Err(DecodeError::Short));
    }
}

// ---------------------------------------------------------------------------
// 2. Bounded sequence deserialization (anti-OOM allocation bombs)
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(256))]

    /// `ReqHead` / `RespHead` enforce `MAX_PAIRS`: up to `MAX_PAIRS` round-trips cleanly,
    /// while `MAX_PAIRS + 1` or a forged huge varint length is refused without allocating.
    #[test]
    fn prop_bounded_pairs_refuses_over_limit_and_forged_varint(
        extra in 1usize..=64,
        huge_claim in (MAX_PAIRS as u64 + 1)..=1_000_000_000u64,
    ) {
        // Real encoded head with MAX_PAIRS + extra entries -> refused by head_from_bytes
        let over_headers: Vec<(String, String)> = (0..MAX_PAIRS + extra)
            .map(|_| (String::new(), String::new()))
            .collect();
        let raw_req = head_to_bytes(&ReqHead { method: "G".into(), url: "/".into(), headers: over_headers.clone() });
        prop_assert!(head_from_bytes::<ReqHead>(&raw_req).is_none(), "ReqHead > MAX_PAIRS must be refused");

        let raw_resp = head_to_bytes(&RespHead { status: 200, headers: over_headers });
        prop_assert!(head_from_bytes::<RespHead>(&raw_resp).is_none(), "RespHead > MAX_PAIRS must be refused");

        // Forged ReqHead claiming `huge_claim` headers in a tiny 10-byte buffer -> refused before OOM
        let mut forged = vec![0u8, 0u8]; // empty method, empty url
        forged.extend_from_slice(&postcard_varint(huge_claim));
        prop_assert!(head_from_bytes::<ReqHead>(&forged).is_none());

        // Forged CellIn::Invoke (variant 0) with forged `env` length > MAX_PAIRS
        let mut forged_invoke = vec![0u8]; // CellIn::Invoke variant 0
        forged_invoke.extend_from_slice(&postcard::to_allocvec(&(
            InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 },
            [0u8; 32],
            0u64,
        )).unwrap());
        forged_invoke.extend_from_slice(&postcard_varint(huge_claim));
        prop_assert!(postcard::from_bytes::<CellIn>(&forged_invoke).is_err());
    }

    /// `EdgeLog::lines` enforces `EDGE_LOG_LINES` and `Frame::SyncHeld` enforces `SYNC_HELD_MAX`
    /// even against forged huge varint length prefixes.
    #[test]
    fn prop_bounded_edge_log_and_sync_held_refuse_over_limit(
        extra in 1usize..=16,
        huge_log_claim in (EDGE_LOG_LINES as u64 + 1)..=1_000_000_000u64,
        huge_held_claim in (SYNC_HELD_MAX as u64 + 1)..=1_000_000_000u64,
    ) {
        let log = EdgeLog {
            deploy: 1,
            at_ns: 1,
            method: "G".into(),
            path: "/".into(),
            outcome: Outcome::Ok,
            status: 200,
            wall_us: 1,
            cpu_us: 1,
            lines: (0..EDGE_LOG_LINES + extra).map(|_| (0u8, String::new())).collect(),
            trap: None,
        };
        let wire = encode(1, &Frame::EdgeUsageReply { items: vec![], logs: vec![log], logs_dropped: 0 });
        prop_assert_eq!(decode(&wire), Err(DecodeError::Malformed), "EdgeLog > EDGE_LOG_LINES must be refused");

        // Forged EdgeLog with huge `lines` varint claim
        let mut forged_log = postcard::to_allocvec(&(1u64, 1u64, "G", "/", Outcome::Ok, 200u16, 1u64, 1u64)).unwrap();
        forged_log.extend_from_slice(&postcard_varint(huge_log_claim));
        prop_assert!(postcard::from_bytes::<EdgeLog>(&forged_log).is_err());

        // Forged SyncHeld: extract variant prefix from an empty SyncHeld frame and replace vec len
        let empty_held = postcard::to_allocvec(&Frame::SyncHeld { held: vec![] }).unwrap();
        let mut forged_held = empty_held[..empty_held.len() - 1].to_vec();
        forged_held.extend_from_slice(&postcard_varint(huge_held_claim));
        let mut wire_held = Vec::with_capacity(HDR + forged_held.len());
        wire_held.extend_from_slice(&((10 + forged_held.len()) as u32).to_le_bytes());
        wire_held.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        wire_held.extend_from_slice(&1u64.to_le_bytes());
        wire_held.extend_from_slice(&forged_held);
        prop_assert_eq!(decode(&wire_held), Err(DecodeError::Malformed), "forged SyncHeld > SYNC_HELD_MAX must be refused");
    }
}

// ---------------------------------------------------------------------------
// 3. JSON-bomb guards (`json_cost`, `json_cost_for`, `json_depth`)
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(512))]

    /// `json_cost`, `json_cost_for`, and `json_depth` never panic or overflow on arbitrary bytes
    /// up to 8 KiB, obey base lower bounds, and are monotonic in `value_size`.
    #[test]
    fn prop_json_guards_total_no_overflow_and_monotonic(
        input in prop_oneof![
            2 => prop::collection::vec(any::<u8>(), 0..=8192),
            3 => prop::collection::vec(
                prop::sample::select(b"{}[]\",:\\0123ab\r\n\t".to_vec()),
                0..=2048,
            ),
        ],
        s1 in 0usize..=256,
        s2 in 0usize..=256,
    ) {
        let d = json_depth(&input);
        prop_assert!(d <= input.len(), "json_depth cannot exceed input length");

        let c = json_cost(&input);
        prop_assert!(c >= input.len().saturating_add(5 * 32), "json_cost must at least cover bytes + root slot");

        let (lo, hi) = if s1 <= s2 { (s1, s2) } else { (s2, s1) };
        prop_assert!(json_cost_for(&input, lo) <= json_cost_for(&input, hi), "json_cost_for must be monotonic in value_size");
    }

    /// On any valid `serde_json::Value` (including strings containing brackets, quotes, and
    /// backslashes), `json_depth` equals the exact structural nesting depth of the parsed `Value`.
    #[test]
    fn prop_json_depth_matches_parsed_value_depth(val in arb_json_value()) {
        let text = serde_json::to_vec(&val).unwrap();
        let parsed: Value = serde_json::from_slice(&text).unwrap();
        prop_assert_eq!(json_depth(&text), value_depth(&parsed));
    }

    /// JSON-bomb scaling checks:
    ///  - `n` empty objects `[{},...]` charge >= `1024 * n`;
    ///  - depth `d` nested arrays/objects report exact `json_depth == d`;
    ///  - an escaped string of length `L` charges >= `4 * L` (bytes + 3x scratch).
    #[test]
    fn prop_json_bomb_shapes_caught(
        n_objs in 1usize..=128,
        depth in 1usize..=120,
        esc_len in 1usize..=512,
    ) {
        // 1. Object bomb
        let mut obj_bomb = String::from("[");
        for i in 0..n_objs {
            if i > 0 { obj_bomb.push(','); }
            obj_bomb.push_str("{\"\":0}");
        }
        obj_bomb.push(']');
        prop_assert!(json_cost(obj_bomb.as_bytes()) >= n_objs * 1024);

        // 2. Nesting bomb (arrays and objects)
        let nested_arr = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        prop_assert_eq!(json_depth(nested_arr.as_bytes()), depth);
        let nested_obj = format!("{}0{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        prop_assert_eq!(json_depth(nested_obj.as_bytes()), depth);

        // 3. Escaped-string scratch bomb
        let esc_str = format!("\"{}\\\\\"", "a".repeat(esc_len));
        prop_assert!(json_cost(esc_str.as_bytes()) >= esc_str.len() + 3 * (esc_len + 2));
    }
}

// ---------------------------------------------------------------------------
// 4. `cont::Assembly`, `has_cap`, `request_bearer`
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(512))]

    /// `Assembly` never exceeds `limit`, never panics on hostile `(total, offset, data)` sequences,
    /// and clears all state after any `Dropped` or `Refused`.
    #[test]
    fn prop_assembly_hostile_sequences_bounded(
        limit in 1usize..=512,
        ops in prop::collection::vec(
            (
                prop_oneof![
                    Just(0usize),
                    Just(usize::MAX),
                    0usize..=1024,
                ],
                0usize..=1024,
                prop::collection::vec(any::<u8>(), 0..=128),
            ),
            1..=32,
        ),
    ) {
        let mut a = Assembly::new(limit);
        for (total, offset, data) in ops {
            match a.push(total, offset, &data) {
                Push::Whole(v) => {
                    prop_assert_eq!(v.len(), total);
                    prop_assert!(total <= limit);
                    prop_assert!(!a.open() && a.got() == 0);
                }
                Push::More => {
                    prop_assert!(a.open());
                    prop_assert!(a.got() > 0 && a.got() < a.total());
                    prop_assert!(a.total() <= limit);
                }
                Push::Dropped | Push::Refused(_) => {
                    prop_assert!(!a.open() && a.got() == 0 && a.total() == 0);
                }
            }
            prop_assert!(a.got() <= limit);
        }
    }

    /// `pieces` + `Assembly` round-trip for any non-empty message and any part size (including 0).
    #[test]
    fn prop_assembly_pieces_roundtrip(
        msg in prop::collection::vec(any::<u8>(), 1..=2048),
        part in 0usize..=512,
    ) {
        let mut a = Assembly::new(msg.len());
        let mut assembled = None;
        for (off, k) in pieces(msg.len(), part) {
            match a.push(msg.len(), off, &msg[off..off + k]) {
                Push::More => prop_assert!(a.open() && a.got() == off + k),
                Push::Whole(v) => {
                    prop_assert!(assembled.is_none());
                    assembled = Some(v);
                }
                other => prop_assert!(false, "unexpected push result: {other:?}"),
            }
        }
        prop_assert_eq!(assembled.as_deref(), Some(msg.as_slice()));
        prop_assert!(!a.open() && a.got() == 0);
    }

    /// `has_cap` matches whole tokens only (never substring/prefix of another cap).
    #[test]
    fn prop_has_cap_whole_word_only(
        base in arb_small_str().prop_filter("non-empty token without delimiters", |s| {
            !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || matches!(c, ';' | ',' | '(' | ')'))
        }),
        suffix in prop::collection::vec(prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789-_".to_vec()), 1..=4)
            .prop_map(|v| String::from_utf8(v).unwrap()),
    ) {
        let longer = format!("{base}{suffix}");
        let label_longer = format!("node (v1; {longer}, other)");
        prop_assert!(!has_cap(&label_longer, &base), "prefix must not match longer cap token");
        prop_assert!(has_cap(&label_longer, &longer));
        prop_assert!(!has_cap(&label_longer, ""));
    }

    /// `request_bearer` never panics on arbitrary bytes and extracts bearer tokens case-insensitively.
    #[test]
    fn prop_request_bearer_total_and_extracts(
        garbage in prop::collection::vec(any::<u8>(), 0..=256),
        tok in prop::collection::vec(prop::sample::select(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/=".to_vec()), 1..=64)
            .prop_map(|v| String::from_utf8(v).unwrap()),
    ) {
        let _ = request_bearer(&garbage);
        let head = format!("{{\"headers\":[[\"X-A\",\"1\"],[\"aUtHoRiZaTiOn\",\"bEaReR {tok}\"]]}}");
        prop_assert_eq!(request_bearer(head.as_bytes()), Some(tok.into_bytes()));
    }
}
