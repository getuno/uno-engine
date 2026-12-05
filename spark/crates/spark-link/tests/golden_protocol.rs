// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Golden wire-format and constant tests for `spark-link` against `docs/NET_PHASE2.md` §5
//! (Noise `NNpsk0_25519_ChaChaPoly_SHA256`, handshake message lengths, record framing, and
//! tamper/replay/reorder refusals).

use spark_link::{
    mix_ephemeral, parse_key, respond, Error, Initiator, RecordBuf, CLOSE_DISPLACED, HELLO_LEN,
    HELLO_MAGIC, KEY_LEN, MAX_DATA, MAX_PLAIN, MAX_RECORD, MIN_RECORD, MSG1_LEN, MSG2_LEN,
    PROLOGUE, PROTOCOL, REC_CLOSE, REC_DATA, REC_PING, REC_PONG, TAG_LEN,
};

#[test]
fn golden_net_phase2_s5_constants() {
    assert_eq!(PROTOCOL, b"Noise_NNpsk0_25519_ChaChaPoly_SHA256");
    assert_eq!(PROLOGUE, b"uno-spark-link/1");
    assert_eq!(HELLO_MAGIC, *b"SPRKLNK1");
    assert_eq!(KEY_LEN, 32);
    assert_eq!(TAG_LEN, 16);
    assert_eq!(HELLO_LEN, 16);
    assert_eq!(MSG1_LEN, 64);
    assert_eq!(MSG2_LEN, 64);
    assert_eq!(MAX_PLAIN, 16_384);
    assert_eq!(MAX_DATA, 16_383);
    assert_eq!(MIN_RECORD, 17);
    assert_eq!(MAX_RECORD, 16_400);
    assert_eq!(REC_DATA, 0);
    assert_eq!(REC_PING, 1);
    assert_eq!(REC_PONG, 2);
    assert_eq!(REC_CLOSE, 3);
    assert_eq!(CLOSE_DISPLACED, 1);
}

#[test]
fn golden_deterministic_handshake_and_record_wire_format() {
    // Fixed non-secret test inputs (deterministic across platforms).
    let psk = [0x11u8; KEY_LEN];
    let e_init = [0x22u8; 32];
    let e_resp = [0x33u8; 32];
    let mut hello2 = [0u8; HELLO_LEN];
    hello2[..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());

    let (init, msg1) = Initiator::new(&psk, e_init).expect("initiator msg1");
    assert_eq!(msg1.len(), 64);

    // Responder accepts msg1 and produces deterministic 64-byte msg2.
    let (mut resp_sess, msg2) = respond(&psk, &msg1, e_resp, &hello2).expect("responder msg2");
    assert_eq!(msg2.len(), 64);

    // Initiator finishes handshake and recovers exact hello2 (boot_id + 8 zero bytes).
    let (mut init_sess, got_hello2) = init.finish(&msg2).expect("initiator finish");
    assert_eq!(got_hello2, hello2);

    // Re-running with identical inputs reproduces identical wire bytes bit-for-bit.
    let (init_b, msg1_b) = Initiator::new(&psk, e_init).unwrap();
    assert_eq!(msg1_b, msg1);
    let (_resp_b, msg2_b) = respond(&psk, &msg1_b, e_resp, &hello2).unwrap();
    assert_eq!(msg2_b, msg2);
    let (_init_sess_b, _) = init_b.finish(&msg2_b).unwrap();

    // Sealed record wire framing: u16 BE body_len (= 1 + data.len() + 16) | AEAD(kind | data).
    let ping_payload = 0x1122_3344_5566_7788u64.to_le_bytes();
    let mut wire = Vec::new();
    init_sess.seal(REC_PING, &ping_payload, &mut wire).unwrap();
    let expected_body_len = (1 + ping_payload.len() + TAG_LEN) as u16;
    assert_eq!(&wire[..2], &expected_body_len.to_be_bytes());
    assert_eq!(wire.len(), 2 + expected_body_len as usize);

    // RecordBuf reassembles 1 byte at a time and Session::open recovers kind & payload.
    let mut rbuf = RecordBuf::new();
    for &b in &wire {
        assert_eq!(rbuf.push(&[b]).unwrap(), 1);
    }
    assert_eq!(rbuf.want(), 0);
    let body = rbuf.body().expect("complete record");
    let (kind, data) = resp_sess.open(body).expect("open ping");
    assert_eq!(kind, REC_PING);
    assert_eq!(data, &ping_payload);
    rbuf.clear();

    // Single-bit flip in any byte of a sealed record body fails with Error::Auth.
    let mut data_wire = Vec::new();
    init_sess.seal(REC_DATA, b"hello-spark", &mut data_wire).unwrap();
    for i in 2..data_wire.len() {
        let mut tampered = data_wire.clone();
        tampered[i] ^= 0x01;
        assert_eq!(resp_sess.open(&mut tampered[2..]), Err(Error::Auth), "byte {i}");
    }
    // Original untampered record STILL opens at the same counter (failed open did not advance rx_n).
    let (k2, d2) = resp_sess.open(&mut data_wire[2..]).unwrap();
    assert_eq!((k2, d2), (REC_DATA, &b"hello-spark"[..]));

    // Replaying the same record fails with Error::Auth (counter advanced).
    assert_eq!(resp_sess.open(&mut data_wire[2..]), Err(Error::Auth));

    // Close record with CLOSE_DISPLACED (1) from responder -> initiator.
    let mut close_wire = Vec::new();
    resp_sess.seal(REC_CLOSE, &[CLOSE_DISPLACED], &mut close_wire).unwrap();
    assert_eq!(&close_wire[..2], &((1 + 1 + TAG_LEN) as u16).to_be_bytes());
    let (ck, cd) = init_sess.open(&mut close_wire[2..]).unwrap();
    assert_eq!((ck, cd), (REC_CLOSE, &[CLOSE_DISPLACED][..]));
}

#[test]
fn golden_record_buf_length_bounds_and_key_helpers() {
    // Length prefix < MIN_RECORD (17) or > MAX_RECORD (16400) rejected with Error::Format.
    for bad_len in [0u16, 1, 16, 16_401, u16::MAX] {
        let mut rbuf = RecordBuf::new();
        assert_eq!(rbuf.push(&bad_len.to_be_bytes()), Err(Error::Format), "len {bad_len}");
    }
    // Exact boundaries MIN_RECORD (17) and MAX_RECORD (16400) accepted by header parser.
    for ok_len in [MIN_RECORD as u16, MAX_RECORD as u16] {
        let mut rbuf = RecordBuf::new();
        assert_eq!(rbuf.push(&ok_len.to_be_bytes()), Ok(2));
        assert_eq!(rbuf.want(), ok_len as usize);
    }

    // parse_key accepts 64 hex chars (mixed case + whitespace) and rejects wrong len / bad hex.
    let hex_key = " 00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF \n"; // gitleaks:allow (a test pattern, not a key)
    let parsed = parse_key(hex_key).expect("valid 64-hex key");
    assert_eq!(parsed[0], 0x00);
    assert_eq!(parsed[15], 0xff);
    assert_eq!(parsed[31], 0xff);
    assert_eq!(parse_key("0011"), None);
    assert_eq!(parse_key(&"g".repeat(64)), None);

    // mix_ephemeral is deterministic and domain-separated by PSK.
    let e1 = mix_ephemeral(&parsed, &[0x55; 32]);
    let e2 = mix_ephemeral(&parsed, &[0x55; 32]);
    let mut other_psk = parsed;
    other_psk[0] ^= 1;
    let e3 = mix_ephemeral(&other_psk, &[0x55; 32]);
    assert_eq!(e1, e2);
    assert_ne!(e1, e3);
}
