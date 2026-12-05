// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Kani (CBMC for Rust) proofs of the parser and the response decoder — docs/VERIFICATION_MAP.md
//! §4 (b) item 2. Compiled only under `cargo kani` (`cfg(kani)`), never in the manager build.
//!
//!   cd manager && cargo kani -p uno-ctl --features testkit --harness parse_total
//!
//! For EVERY 256-byte slot image (not a sample: CBMC explores all 2^2048 values symbolically):
//! * `parse` returns — no panic, no arithmetic overflow, no out-of-bounds read;
//! * an accepted request is canonical: `encode` gives back the input bytes, and the request
//!   satisfies the context-free invariants of `testkit::check_request`;
//! * a refused request yields a well-formed error response that survives the wire.
//! The same for `Response::decode` on every 256-byte response image, and for short/long inputs.
use crate::testkit::check_request;
use crate::*;

/// One 256-byte slot image, unconstrained.
fn any_slot() -> [u8; REQ_SIZE] {
    kani::any()
}

fn parse_properties(raw: &[u8]) {
    match parse(raw) {
        Ok(req) => {
            assert!(raw.len() == REQ_SIZE);
            assert!(&req.encode()[..] == raw, "accepted input is canonical");
            assert!(check_request(&req).is_ok(), "accepted request keeps the invariants");
        }
        Err(rej) => {
            assert!(rej.status != Status::Ok);
            let rsp = Response::from_reject(&rej);
            let back = Response::decode(&rsp.encode()).expect("error response decodes");
            assert!(back.status == rej.status && back.seq == rej.seq && back.opcode == rej.opcode);
            assert!(matches!(back.body, Body::None));
        }
    }
}

/// Any 256-byte request image. Does not fit 16 GB (20.11); proved in parts (registry `parse_total`):
/// the 19 `parse_op_*` below, `parse_header_refused` (the other images) and `reject_response_roundtrip`.
#[kani::proof]
#[kani::unwind(260)]
fn parse_total() {
    let raw = any_slot();
    parse_properties(&raw);
}

/// `parse_properties` per opcode, split the way `parse_op_snapshot_drop` below is (11.11: the plain
/// form ran CBMC out of 9.5 GB — on a 256-byte array CBMC does not see the fixed opcode and explores
/// `encode` for every command and `Response` round trip for every body). Each harness takes EVERY
/// 256-byte image with the magic at 0..4, major version 1 at 4..6 and its opcode at 12..14 (the other
/// 248 bytes unconstrained) and proves:
/// * `parse` returns: no panic, no arithmetic overflow, no out-of-bounds read;
/// * an accepted request is the command of that opcode (the `let ... else`), re-encodes to the input
///   byte for byte (so every reserved byte and every unknown flag bit of that layout is zero), and
///   `testkit::check_request` holds for it (what that checks per command: `formal/kani/README.md`);
/// * a refusal never has status `Ok`; that every such refusal survives the wire as an error response
///   is `reject_response_roundtrip` (one proof for the `Err` arm of every `parse_*` harness).
/// Together with `reject_response_roundtrip` that is exactly `parse_properties` on these images:
/// nothing weakened. The re-encode and `check_request` run on a request rebuilt with the variant
/// spelled out (`$cmd`) and proved equal to the parsed one, so `encode` and `check_request` give the
/// same answer as on `req` but CBMC explores only that variant.
macro_rules! parse_op {
    ($(#[$doc:meta])* $name:ident, $op:expr, $pat:pat => $cmd:expr) => {
        $(#[$doc])*
        #[kani::proof]
        #[kani::unwind(260)]
        fn $name() {
            let mut raw = any_slot();
            raw[0..4].copy_from_slice(&REQ_MAGIC.to_le_bytes());
            raw[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
            raw[12..14].copy_from_slice(&($op as Opcode).wire().to_le_bytes());
            match parse(&raw) {
                Ok(req) => {
                    let $pat = req.cmd else {
                        panic!(concat!(stringify!($op), " parsed as another command"))
                    };
                    let same = Request { hdr: req.hdr, cmd: $cmd };
                    assert!(same == req, "the rebuilt request is the parsed one");
                    assert!(same.encode() == raw, "accepted input is canonical");
                    assert!(check_request(&same).is_ok(), "accepted request keeps the invariants");
                }
                Err(rej) => assert!(rej.status != Status::Ok, "a refusal is never Ok"),
            }
        }
    };
}
parse_op!(
    /// HELLO (0x01): accepted => flags 0 and bytes 32..256 zero. `check_request` has no HELLO rule
    /// (that `vm_id` and `incarnation` are 0 is enforced by `parse` but not asserted here).
    parse_op_hello, Opcode::Hello, Command::Hello => Command::Hello
);
parse_op!(
    /// CREATE (0x10): accepted => flags 0, reserved 69..72, 102..104 and 120..256 zero (1.5; from
    /// 1.6, branch rtc, 120..128 is `wall_clock_ns`, any value re-encoded as is, and 128..256 zero);
    /// `vm_id` != 0, `incarnation` 0, `tenant` != 0, 1 <= `vcpu_online` <= `vcpu_possible` <= 64,
    /// both memory sizes non-zero multiples of 2 MiB up to 1 TiB with `mem_max` <= `mem_possible`,
    /// the per-vCPU budget within [100 us, period], the first disk ring set and the rings distinct,
    /// `console_ring` 0 or PRESENT | a window no other ring of the VM uses.
    parse_op_create, Opcode::Create, Command::Create(c) => Command::Create(c)
);
parse_op!(
    /// DESTROY (0x11): accepted => flags 0, bytes 32..256 zero, `vm_id` != 0.
    parse_op_destroy, Opcode::Destroy, Command::Destroy => Command::Destroy
);
parse_op!(
    /// PAUSE (0x12): accepted => flags 0, bytes 32..256 zero, `vm_id` != 0.
    parse_op_pause, Opcode::Pause, Command::Pause => Command::Pause
);
parse_op!(
    /// RESUME (0x13): accepted => flags 0, bytes 32..256 zero, `vm_id` != 0.
    parse_op_resume, Opcode::Resume, Command::Resume => Command::Resume
);
parse_op!(
    /// POWER (0x14, 1.3): accepted => flags 0, 33..36 and 40..256 zero, a defined action,
    /// `grace_ms` <= 600 000, `vm_id` != 0.
    parse_op_power, Opcode::Power,
    Command::Power { action, grace_ms } => Command::Power { action, grace_ms }
);
parse_op!(
    /// SNAPSHOT (0x20): accepted => no flag but RESUME_AFTER and INCREMENTAL, 48..256 zero,
    /// `snapshot_handle` != 0, INCREMENTAL exactly when `parent_handle` != 0, `vm_id` != 0.
    parse_op_snapshot, Opcode::Snapshot, Command::Snapshot(s) => Command::Snapshot(s)
);
parse_op!(
    /// RESTORE (0x21, 1.4 fields): accepted => no flag but LAZY and FRESH_IDENTITY, FRESH_IDENTITY
    /// exactly when `identity_mask` != 0, 46..48 and 52..256 zero, `snapshot_handle` != 0, no unknown
    /// mask bit, IDENTITY_MAC exactly when `guest_mac` != 0 and then a unicast MAC, `vm_id` != 0.
    parse_op_restore, Opcode::Restore, Command::Restore(s) => Command::Restore(s)
);
parse_op!(
    /// FORK (0x22, reserved command): accepted => no flag but CHILD_PAUSED, 52..56, 62..64 and
    /// 68..256 zero, `child_id` != 0 and != `vm_id`, the first disk ring set, `vm_id` != 0.
    parse_op_fork, Opcode::Fork, Command::Fork(f) => Command::Fork(f)
);
parse_op!(
    /// DIRTY_LOG (0x23, reserved command): accepted => flags 0, 33..40 and 48..256 zero, a defined
    /// op, `vm_id` != 0.
    parse_op_dirty_log, Opcode::DirtyLog, Command::DirtyLog(d) => Command::DirtyLog(d)
);
parse_op!(
    /// SET_BUDGET (0x30): accepted => flags 0, 40..256 zero, period within [1 000, 1 000 000] us,
    /// quota >= 100 us, `vm_id` != 0.
    parse_op_set_budget, Opcode::SetBudget, Command::SetBudget(b) => Command::SetBudget(b)
);
parse_op!(
    /// BALLOON_TARGET (0x31): accepted => flags 0, 40..256 zero, the target a non-zero multiple of
    /// 2 MiB up to 1 TiB, `vm_id` != 0.
    parse_op_balloon_target, Opcode::BalloonTarget,
    Command::BalloonTarget { target_bytes } => Command::BalloonTarget { target_bytes }
);
parse_op!(
    /// SET_VCPUS (0x32): accepted => flags 0, 34..256 zero, 1 <= `vcpu_online` <= 64, `vm_id` != 0.
    parse_op_set_vcpus, Opcode::SetVcpus,
    Command::SetVcpus { vcpu_online } => Command::SetVcpus { vcpu_online }
);
parse_op!(
    /// SET_MEM_MAX (0x33): accepted => flags 0, 40..256 zero, the size a non-zero multiple of 2 MiB
    /// up to 1 TiB, `vm_id` != 0.
    parse_op_set_mem_max, Opcode::SetMemMax,
    Command::SetMemMax { mem_max_bytes } => Command::SetMemMax { mem_max_bytes }
);
parse_op!(
    /// SET_GUEST_ADDR (0x34, 1.3): accepted => flags 0, 38..40 and 44..256 zero, the MAC zero or unicast,
    /// the IPv4 zero or unicast outside 0/8, 127/8, 224/3, `vm_id` != 0.
    parse_op_set_guest_addr, Opcode::SetGuestAddr,
    Command::SetGuestAddr { guest_mac, guest_ip4 } => Command::SetGuestAddr { guest_mac, guest_ip4 }
);
parse_op!(
    /// STATS (0x40): accepted => flags 0, bytes 32..256 zero. `check_request` has no STATS rule.
    parse_op_stats, Opcode::Stats, Command::Stats => Command::Stats
);
parse_op!(
    /// LIST (0x41): accepted => flags 0, 36..256 zero (any cursor). `check_request` has no LIST rule.
    parse_op_list, Opcode::List, Command::List { cursor } => Command::List { cursor }
);
parse_op!(
    /// EVENT (0x42): accepted => flags 0, bytes 32..256 zero. `check_request` has no EVENT rule.
    parse_op_event, Opcode::Event, Command::Event => Command::Event
);

/// `parse_properties` for `SNAPSHOT_DROP` (uno-ctl 1.5), cut in two so that each half fits 9.5 GB of
/// CBMC on the dev machine (the `parse_op!` form ran out of memory: on a 256-byte array CBMC does not see the fixed
/// opcode and explores `encode` for every command and `decode` for every response body). Together the
/// two harnesses prove exactly what `parse_op!` states, for EVERY 256-byte image with the magic, major
/// version 1 and opcode 0x24 (the other 248 bytes unconstrained):
/// * here: `parse` returns without a panic, an overflow or an out-of-bounds read; an accepted request
///   is a `SnapshotDrop` (no other command comes out of opcode 0x24), `encode` gives back the input
///   bytes, and `check_request` holds; a refusal never has status `Ok`;
/// * `reject_response_roundtrip` below: EVERY refusal (any status but `Ok`, any detail, seq, opcode)
///   becomes an error response that decodes to the same status, seq and opcode with no body.
/// The re-encode runs on a request rebuilt with the variant spelled out: equal to `req` (the `let
/// else` proves the variant), so `encode` gives the same bytes, but CBMC no longer explores the other
/// variants. 11.11 (dev machine, Kani 0.68 / CBMC 6.11): SUCCESSFUL, 323 s, peak 8.3 GB.
#[kani::proof]
#[kani::unwind(260)]
fn parse_op_snapshot_drop() {
    let mut raw = any_slot();
    raw[0..4].copy_from_slice(&REQ_MAGIC.to_le_bytes());
    raw[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
    raw[12..14].copy_from_slice(&Opcode::SnapshotDrop.wire().to_le_bytes());
    match parse(&raw) {
        Ok(req) => {
            let Command::SnapshotDrop { snapshot_handle } = req.cmd else {
                panic!("opcode 0x24 parsed as another command")
            };
            let same = Request { hdr: req.hdr, cmd: Command::SnapshotDrop { snapshot_handle } };
            assert!(same == req);
            assert!(same.encode() == raw, "accepted input is canonical");
            assert!(check_request(&same).is_ok(), "accepted request keeps the invariants");
        }
        Err(rej) => assert!(rej.status != Status::Ok),
    }
}

/// The refusal half of `parse_properties`, for EVERY `Reject` a parser can return (status not `Ok`;
/// detail, seq, opcode any): the error response survives the wire. Covers the `Err` arm of every
/// `parse_*` harness. 11.11 (dev machine): SUCCESSFUL, 931 s, peak 7.7 GB.
#[kani::proof]
#[kani::unwind(260)]
fn reject_response_roundtrip() {
    let Some(status) = Status::from_wire(kani::any()) else { return };
    kani::assume(status != Status::Ok);
    let rej = Reject { status, detail: kani::any(), seq: kani::any(), opcode: kani::any() };
    let rsp = Response::from_reject(&rej);
    let back = Response::decode(&rsp.encode()).expect("error response decodes");
    assert!(back.status == rej.status && back.seq == rej.seq && back.opcode == rej.opcode);
    assert!(matches!(back.body, Body::None));
}

/// Inputs shorter than 256 bytes: never a panic, always `BadLength`. Every length 0..=255 as a
/// concrete slice of one unconstrained 256-byte image (all contents, all lengths). Longer inputs
/// are not covered here (parse() refuses them by the same `raw.len() != REQ_SIZE` check).
///
/// 12.11 (Kani on the Intel host, with `--max-field-sensitivity-array-size 256`): in one harness the
/// 256 iterations did not fit 45 min (symbolic execution slows down as its state grows: iteration 70
/// at 3 min, 219 at 34 min, 250 when stopped at 45 min, 6.39 GiB), so the lengths are split in four
/// ranges, one harness each. Together they are exactly the 256 lengths of
/// the one-harness form: nothing weakened.
macro_rules! parse_short {
    ($name:ident, $lo:expr, $hi:expr) => {
        #[kani::proof]
        #[kani::unwind(70)]
        fn $name() {
            let raw = any_slot();
            for n in $lo..$hi {
                let r = parse(&raw[..n]);
                assert!(matches!(r, Err(Reject { status: Status::BadLength, .. })));
            }
        }
    };
}

parse_short!(parse_short_0_64, 0, 64);
parse_short!(parse_short_64_128, 64, 128);
parse_short!(parse_short_128_192, 128, 192);
parse_short!(parse_short_192_256, 192, REQ_SIZE);

/// What `decode` accepts it re-encodes to the same bytes, except the minor version (bytes 6..8):
/// a client takes the answer of a newer manager (minor versions only add things) and does not
/// keep its number, `encode` writes its own `VERSION_MINOR`. Re-decoding gives the same response.
fn response_canonical(raw: &[u8; RSP_SIZE]) {
    if let Ok(rsp) = Response::decode(raw) {
        response_roundtrip(raw, &rsp);
    }
}

/// The two assertions of `response_canonical` for a response `rsp` that `decode(raw)` returned.
fn response_roundtrip(raw: &[u8; RSP_SIZE], rsp: &Response) {
    let back = rsp.encode();
    assert!(back[..6] == raw[..6] && back[8..] == raw[8..], "accepted response is canonical");
    assert!(Response::decode(&back) == Ok(*rsp), "re-decodes to the same response");
}

fn wire_u16(raw: &[u8; RSP_SIZE], at: usize) -> u16 {
    u16::from_le_bytes([raw[at], raw[at + 1]])
}

/// A response image with the magic and major version right, `status` at 12 and `opcode` at 14
/// fixed or left free by `pick`. The other 248 bytes are unconstrained.
fn rsp_with(pick: fn(u16, u16) -> bool) -> [u8; RSP_SIZE] {
    let raw: [u8; RSP_SIZE] = kani::any();
    kani::assume(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) == RSP_MAGIC);
    kani::assume(wire_u16(&raw, 4) == VERSION_MAJOR);
    kani::assume(pick(wire_u16(&raw, 12), wire_u16(&raw, 14)));
    raw
}

/// A response image with the magic, major version 1, status `Ok` and `opcode` written in (CBMC then
/// sees them as constants; with `kani::assume` on free bytes it does not, and explores every body).
/// The other 248 bytes are unconstrained: the same set of images as `rsp_with` with that pick.
fn rsp_ok(opcode: Opcode) -> [u8; RSP_SIZE] {
    let mut raw: [u8; RSP_SIZE] = kani::any();
    raw[0..4].copy_from_slice(&RSP_MAGIC.to_le_bytes());
    raw[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
    raw[12..14].copy_from_slice(&OK.to_le_bytes());
    raw[14..16].copy_from_slice(&opcode.wire().to_le_bytes());
    raw
}

const OK: u16 = Status::Ok.wire();

/// Any 256-byte response image (all statuses and opcodes in one run). Does not fit 16 GB on the
/// Intel host (20.11). Proved instead in parts (registry `response_decode_total`): a wrong magic or
/// major is refused (`response_bad_header_refused`), the rest split by body kind below
/// (`response_canonical_error`, `_no_body`, `_hello`, `_create`, STATS, LIST, EVENT — the LIST, EVENT
/// and VM STATS classes through the kani-light halves `rcs_*_dec` / `rcs_*_enc` at the end of this
/// file), and `response_decode_no_panic`. Kept as the one-line statement of the property.
#[kani::proof]
#[kani::unwind(260)]
fn response_decode_total() {
    let raw: [u8; RSP_SIZE] = kani::any();
    response_canonical(&raw);
}

/// Seam X1 (docs/FFI_SEAMS_1110.md), the response round trip by body kind.
/// `_error` and `_no_body`: `response_canonical` on these images, with the round trip run on a copy
/// rebuilt with `Body::None` and proved equal to the decoded response (as `response_canonical_ok`
/// below), so `encode` and the re-decode do not explore the other bodies.
fn response_canonical_none(raw: &[u8; RSP_SIZE]) {
    if let Ok(rsp) = Response::decode(raw) {
        let Body::None = rsp.body else { panic!("decoded with a body") };
        let same = Response { body: Body::None, ..rsp };
        assert!(same == rsp);
        response_roundtrip(raw, &same);
    }
}

#[kani::proof]
#[kani::unwind(260)]
fn response_canonical_error() {
    response_canonical_none(&rsp_with(|st, _| st != OK));
}

#[kani::proof]
#[kani::unwind(260)]
fn response_canonical_no_body() {
    response_canonical_none(&rsp_with(|st, op| {
        st == OK
            && !matches!(
                Opcode::from_wire(op),
                Some(Opcode::Hello | Opcode::Create | Opcode::Stats | Opcode::List | Opcode::Event)
            )
    }));
}

/// `response_canonical` on EVERY image with status `Ok` and a body opcode (`rsp_ok`), the way
/// `parse_op_*` does it (12.11: the `rsp_with` form of `_hello` ran CBMC out of 9.5 GiB on the Intel
/// host even with `--max-field-sensitivity-array-size 256`). An accepted response has the body of
/// that opcode (the `let ... else`); the round trip runs on a copy rebuilt with status, opcode and
/// body variant spelled out and proved equal to the decoded one, so the assertions are exactly
/// those of `response_canonical`, but CBMC explores only that body in `encode` and in the re-decode.
macro_rules! response_canonical_ok {
    ($name:ident, $op:expr, $pat:pat => $body:expr) => {
        response_canonical_ok!($name, rsp_ok($op), $op, $pat => $body);
    };
    ($name:ident, $raw:expr, $op:expr, $pat:pat => $body:expr) => {
        #[kani::proof]
        #[kani::unwind(260)]
        fn $name() {
            let raw = $raw;
            if let Ok(rsp) = Response::decode(&raw) {
                let $pat = rsp.body else { panic!("decoded with the body of another opcode") };
                let same = Response { status: Status::Ok, opcode: $op.wire(), body: $body, ..rsp };
                assert!(same == rsp);
                response_roundtrip(&raw, &same);
            }
        }
    };
}

response_canonical_ok!(response_canonical_hello, Opcode::Hello, Body::Hello(h) => Body::Hello(h));
response_canonical_ok!(response_canonical_create, Opcode::Create,
    Body::Created { meta_bytes } => Body::Created { meta_bytes });
response_canonical_ok!(response_canonical_list, Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_event, Opcode::Event, Body::Events(p) => Body::Events(p));

/// `rsp_ok` with the 2-byte entry count at `at` written in as well.
fn rsp_ok_count(opcode: Opcode, at: usize, count: u16) -> [u8; RSP_SIZE] {
    let mut raw = rsp_ok(opcode);
    raw[at..at + 2].copy_from_slice(&count.to_le_bytes());
    raw
}

// LIST and EVENT by entry count. 12.11: `response_canonical_list` (count free) ran CBMC out of 9.5 GiB
// on the Intel host after 18 min; with the count a constant the entry loops of `decode` and
// `encode` have a fixed length. Counts 0..=LIST_MAX (9) and 0..=EVENT_MAX (6), one harness each, as
// in `response_canonical_ok`; every larger count is refused by `decode` (`_list_over`, `_event_over`:
// stronger than `response_canonical`, which holds on a refused image). Together: every image of
// `response_canonical_list` / `_event`, nothing weakened. 20.11: these one-harness forms do not fit 16 GB
// on the Intel host either; each class is proved by its kani-light halves (`rcs_list_K_dec` /
// `rcs_list_K_enc`, `rcs_event_K_*`) at the end of this file — the registry runs those.
response_canonical_ok!(response_canonical_list_0, rsp_ok_count(Opcode::List, 36, 0), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_1, rsp_ok_count(Opcode::List, 36, 1), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_2, rsp_ok_count(Opcode::List, 36, 2), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_3, rsp_ok_count(Opcode::List, 36, 3), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_4, rsp_ok_count(Opcode::List, 36, 4), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_5, rsp_ok_count(Opcode::List, 36, 5), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_6, rsp_ok_count(Opcode::List, 36, 6), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_7, rsp_ok_count(Opcode::List, 36, 7), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_8, rsp_ok_count(Opcode::List, 36, 8), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_list_9, rsp_ok_count(Opcode::List, 36, 9), Opcode::List, Body::List(p) => Body::List(p));
response_canonical_ok!(response_canonical_event_0, rsp_ok_count(Opcode::Event, 32, 0), Opcode::Event, Body::Events(p) => Body::Events(p));
response_canonical_ok!(response_canonical_event_1, rsp_ok_count(Opcode::Event, 32, 1), Opcode::Event, Body::Events(p) => Body::Events(p));
response_canonical_ok!(response_canonical_event_2, rsp_ok_count(Opcode::Event, 32, 2), Opcode::Event, Body::Events(p) => Body::Events(p));
response_canonical_ok!(response_canonical_event_3, rsp_ok_count(Opcode::Event, 32, 3), Opcode::Event, Body::Events(p) => Body::Events(p));
response_canonical_ok!(response_canonical_event_4, rsp_ok_count(Opcode::Event, 32, 4), Opcode::Event, Body::Events(p) => Body::Events(p));
response_canonical_ok!(response_canonical_event_5, rsp_ok_count(Opcode::Event, 32, 5), Opcode::Event, Body::Events(p) => Body::Events(p));
response_canonical_ok!(response_canonical_event_6, rsp_ok_count(Opcode::Event, 32, 6), Opcode::Event, Body::Events(p) => Body::Events(p));

#[kani::proof]
#[kani::unwind(260)]
fn response_canonical_list_over() {
    let raw = rsp_ok(Opcode::List);
    kani::assume(usize::from(wire_u16(&raw, 36)) > LIST_MAX);
    assert!(Response::decode(&raw).is_err());
}

#[kani::proof]
#[kani::unwind(260)]
fn response_canonical_event_over() {
    let raw = rsp_ok(Opcode::Event);
    kani::assume(usize::from(wire_u16(&raw, 32)) > EVENT_MAX);
    assert!(Response::decode(&raw).is_err());
}

/// STATS by scope word (32..36) written in: VM, node, anything else (refused by `decode`). 12.11: the
/// scope-free `response_canonical_stats` below ran CBMC out of 9.5 GiB on the Intel host after 17 min.
/// Together the three are every image of `response_canonical_stats`, nothing weakened.
fn rsp_ok_scope(scope: u32) -> [u8; RSP_SIZE] {
    let mut raw = rsp_ok(Opcode::Stats);
    raw[32..36].copy_from_slice(&scope.to_le_bytes());
    raw
}

response_canonical_ok!(response_canonical_stats_vm, rsp_ok_scope(STATS_SCOPE_VM), Opcode::Stats,
    Body::VmStats(s) => Body::VmStats(s));
response_canonical_ok!(response_canonical_stats_node, rsp_ok_scope(STATS_SCOPE_NODE), Opcode::Stats,
    Body::NodeStats(s) => Body::NodeStats(s));

#[kani::proof]
#[kani::unwind(260)]
fn response_canonical_stats_other_scope() {
    let raw = rsp_ok(Opcode::Stats);
    let scope = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
    kani::assume(scope != STATS_SCOPE_VM && scope != STATS_SCOPE_NODE);
    assert!(Response::decode(&raw).is_err());
}

/// STATS has two bodies (scope word at 32): both are allowed, the rest as above. Does not fit (20.11);
/// proved as `rcs_stats_vm_dec` + `rcs_stats_vm_enc` + `_stats_node` + `_stats_other_scope`.
#[kani::proof]
#[kani::unwind(260)]
fn response_canonical_stats() {
    let raw = rsp_ok(Opcode::Stats);
    if let Ok(rsp) = Response::decode(&raw) {
        let body = match rsp.body {
            Body::VmStats(s) => Body::VmStats(s),
            Body::NodeStats(s) => Body::NodeStats(s),
            _ => panic!("STATS decoded with another body"),
        };
        let same = Response { status: Status::Ok, opcode: Opcode::Stats.wire(), body, ..rsp };
        assert!(same == rsp);
        response_roundtrip(&raw, &same);
    }
}

// ---- the seam with raw addresses: shared::raw (docs/FFI_SEAMS_1110.md, seam X1)
//
// `RawReqWindow::new` / `RawRspWindow::new` take the addresses the system description gives
// (cfg.ctl_req_vaddr, cfg.ctl_rsp_vaddr). Under the contract of `new` (valid for REQ_SIZE /
// RSP_SIZE bytes) every load/store stays inside the slot for EVERY word index, and a null or
// misaligned base is refused. Kani checks each pointer access against the bounds of the buffer.
#[allow(unsafe_code)]
mod raw_windows {
    use crate::shared::raw::{RawReqWindow, RawRspWindow};
    use crate::shared::{ReqWindow, RspWindow, REQ_WORDS, RSP_WORDS};

    #[kani::proof]
    fn raw_req_window_in_bounds() {
        let slot: [u64; REQ_WORDS] = kani::any();
        // SAFETY: `slot` is REQ_SIZE bytes, 8-byte aligned, alive for the whole harness.
        let w = unsafe { RawReqWindow::new(slot.as_ptr().cast::<u8>()) }.expect("aligned, non-null");
        let word: usize = kani::any();
        let v = w.load(word);
        if word < REQ_WORDS {
            assert!(v == slot[word]);
        } else {
            assert!(v == 0);
        }
    }

    #[kani::proof]
    fn raw_rsp_window_in_bounds() {
        let mut slot = [0u64; RSP_WORDS];
        // SAFETY: as above, writable.
        let w = unsafe { RawRspWindow::new(slot.as_mut_ptr().cast::<u8>()) }.expect("aligned, non-null");
        let word: usize = kani::any();
        let value: u64 = kani::any();
        w.store(word, value);
        for (i, s) in slot.iter().enumerate() {
            assert!(*s == if i == word { value } else { 0 });
        }
    }

    #[kani::proof]
    fn raw_windows_refuse_bad_base() {
        let addr: usize = kani::any();
        kani::assume(addr == 0 || addr % 8 != 0);
        // SAFETY: `new` only inspects the address; it is refused before any access.
        unsafe {
            assert!(RawReqWindow::new(addr as *const u8).is_none());
            assert!(RawRspWindow::new(addr as *mut u8).is_none());
        }
    }
}

/// The lighter half of `response_decode_total` (which does not fit 30 min on the dev machine): for EVERY
/// 256-byte response image `decode` returns without a panic, an overflow or an out-of-bounds read.
/// The client side of seam X1 (docs/FFI_SEAMS_1110.md): the controller, b1/unoctl, the driver.
#[kani::proof]
#[kani::unwind(260)]
fn response_decode_no_panic() {
    let raw: [u8; RSP_SIZE] = kani::any();
    let _ = Response::decode(&raw);
}


// =============================================================================================
// kani-light (20.11): `response_canonical` split in two lighter halves per body class.
//
// Why: the one-harness form (`response_canonical_ok!` above) runs `decode`, `encode` and `decode`
// again on one symbolic image. Every early `return Err` of `decode` leaves the cursor at its own
// offset; where the paths join, CBMC carries the cursor as a merged symbolic value, so the loop of
// `Rd::rest_is_zero` and the entry loops of `encode` unwind to the bound (259), and the second
// `decode` doubles all of it. 20.11 on the Intel reference machine that did not fit 16 GB even for LIST with 0
// entries. The halves below run `decode` once (`_dec`) or not at all (`_enc`).
//
// The model. For a body class (status `Ok`, an opcode, a fixed count or scope — the images of one
// `response_canonical_*` harness above), `X_acc(c)` and `X_spec(c)` read the image at the fixed
// offsets `Response::encode` writes: `acc` says whether it is a well-formed response, `spec` is the response
// it stands for. Both are applied to `canon(raw)`: `raw` with the minor version (6..8) replaced by
// `VERSION_MINOR`, so by construction neither depends on bytes 6..8:
//     (I)  canon(raw) = canon(raw')  for any raw' that differs from raw only in 6..8, and
//          canon(canon(raw)) = canon(raw).
//
// The halves, for EVERY image `raw` of the class (the other bytes unconstrained, as before):
//     (D)  `_dec`: decode(raw) is Ok exactly when acc(canon(raw)), and then decode(raw) == Ok(spec(canon(raw)));
//     (E)  `_enc`: if acc(canon(raw)) then encode(spec(canon(raw))) == canon(raw) — all 256 bytes.
//
// (D) and (E) together give exactly `response_canonical` on the class (nothing weakened):
// let decode(raw) == Ok(r).
//   1. By (D): acc(canon(raw)) and r == spec(canon(raw)).
//   2. By (E): back := encode(r) == canon(raw). canon(raw) differs from raw only in 6..8, so
//      back[..6] == raw[..6] and back[8..] == raw[8..] — the first assertion of `response_canonical`.
//   3. back is an image of the same class: it agrees with raw outside 6..8, and the class fixes only
//      bytes outside 6..8 (magic 0..4, major 4..6, status 12..14, opcode 14..16, count or scope).
//      By (I) canon(back) == canon(canon(raw)) == canon(raw), so acc(canon(back)) holds and (D) on
//      back gives decode(back) == Ok(spec(canon(raw))) == Ok(r) — the second assertion.
// Conversely the halves are not stronger than needed by accident: (D) also says what decode refuses,
// and (E) is stated only for images decode accepts — so a failure of either is a real defect of
// `decode` or `encode` (or of the model, which (D) then shows).
// =============================================================================================

fn le16(c: &[u8; RSP_SIZE], at: usize) -> u16 {
    u16::from_le_bytes([c[at], c[at + 1]])
}

fn le32(c: &[u8; RSP_SIZE], at: usize) -> u32 {
    u32::from_le_bytes([c[at], c[at + 1], c[at + 2], c[at + 3]])
}

fn le64(c: &[u8; RSP_SIZE], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&c[at..at + 8]);
    u64::from_le_bytes(b)
}

/// Bytes lo..hi of `c` are all zero (no early exit: one straight-line conjunction).
fn zero(c: &[u8; RSP_SIZE], lo: usize, hi: usize) -> bool {
    let mut z = true;
    let mut i = lo;
    while i < hi {
        z &= c[i] == 0;
        i += 1;
    }
    z
}

/// `raw` with the minor version (6..8) replaced by `VERSION_MINOR`, what `encode` writes there.
fn canon(raw: &[u8; RSP_SIZE]) -> [u8; RSP_SIZE] {
    let mut c = *raw;
    c[6..8].copy_from_slice(&VERSION_MINOR.to_le_bytes());
    c
}

/// Header rules of every `Ok` body class: magic, major, status and opcode are fixed by the class;
/// the flags word (22..24) has no bit but MORE.
fn hdr_acc(c: &[u8; RSP_SIZE]) -> bool {
    le16(c, 22) & !RSP_F_MORE == 0
}

fn hdr_spec(c: &[u8; RSP_SIZE], opcode: Opcode, body: Body) -> Response {
    Response {
        seq: le32(c, 8),
        opcode: opcode.wire(),
        status: Status::Ok,
        detail: le32(c, 16),
        events_pending: le16(c, 20),
        more: le16(c, 22) & RSP_F_MORE != 0,
        incarnation: le64(c, 24),
        body,
    }
}

/// LIST with `k` entries (count word at 36 == k): next_cursor 32..36, 38..40 zero, entry i at
/// 40 + 24 i (vm_id, incarnation, state, stop_reason, vcpu_online, 4 zero bytes), the rest zero.
fn list_acc(c: &[u8; RSP_SIZE], k: usize) -> bool {
    let mut ok = hdr_acc(c) & zero(c, 38, 40);
    let mut i = 0;
    while i < k {
        let b = 40 + 24 * i;
        ok &= VmState::from_wire(c[b + 16]).is_some();
        ok &= StopReason::from_wire(c[b + 17]).is_some();
        ok &= zero(c, b + 20, b + 24);
        i += 1;
    }
    ok & zero(c, 40 + 24 * k, RSP_SIZE)
}

fn list_spec(c: &[u8; RSP_SIZE], k: usize) -> Response {
    list_spec_with(c, k, VmState::from_wire(c[40 + 16]).unwrap_or(VmState::Created))
}

/// `list_spec` with the state of entry 0 given (for `k` >= 1; ignored for `k` == 0, whose entry 0 is
/// the filler). `list_spec(c, k) == list_spec_with(c, k, s)` whenever `VmState::from_wire(c[56]) ==
/// Some(s)`, by the definition above. Why it exists: `Body` keeps its variant in a niche of the state
/// byte of `ListPage::entries[0]` (rustc layout, 224 bytes, no tag byte), so with that state symbolic
/// CBMC cannot tell the variant and `encode` explores every body; with it a constant it can.
fn list_spec_with(c: &[u8; RSP_SIZE], k: usize, state0: VmState) -> Response {
    let mut p = ListPage::EMPTY;
    p.next_cursor = le32(c, 32);
    p.count = k as u16;
    let mut i = 0;
    while i < k {
        let b = 40 + 24 * i;
        p.entries[i] = ListEntry {
            vm_id: le64(c, b),
            incarnation: le64(c, b + 8),
            state: if i == 0 { state0 } else { VmState::from_wire(c[b + 16]).unwrap_or(VmState::Created) },
            stop_reason: StopReason::from_wire(c[b + 17]).unwrap_or(StopReason::None),
            vcpu_online: le16(c, b + 18),
        };
        i += 1;
    }
    hdr_spec(c, Opcode::List, Body::List(p))
}

/// EVENT with `k` records (count word at 32 == k): 34..40 zero, record i at 40 + 32 i (vm_id,
/// incarnation, kind, code, count, arg), the rest zero.
fn event_acc(c: &[u8; RSP_SIZE], k: usize) -> bool {
    let mut ok = hdr_acc(c) & zero(c, 34, 40);
    let mut i = 0;
    while i < k {
        ok &= EventKind::from_wire(le16(c, 40 + 32 * i + 16)).is_some();
        i += 1;
    }
    ok & zero(c, 40 + 32 * k, RSP_SIZE)
}

fn event_spec(c: &[u8; RSP_SIZE], k: usize) -> Response {
    let mut p = EventPage::EMPTY;
    p.count = k as u16;
    let mut i = 0;
    while i < k {
        let b = 40 + 32 * i;
        p.records[i] = EventRecord {
            vm_id: le64(c, b),
            incarnation: le64(c, b + 8),
            kind: EventKind::from_wire(le16(c, b + 16)).unwrap_or(EventKind::VmCrashed),
            code: le16(c, b + 18),
            count: le32(c, b + 20),
            arg: le64(c, b + 24),
        };
        i += 1;
    }
    hdr_spec(c, Opcode::Event, Body::Events(p))
}

/// The identity rule of a VM STATS body (192..203): what `decode_vm_stats` accepts, negated.
fn identity_ok(mask: u32, applied: u32, code: u16, state: u8) -> bool {
    state <= IDENTITY_DONE
        && (state == IDENTITY_NONE) == (mask == 0)
        && applied & !mask == 0
        && (state == IDENTITY_DONE || code == 0)
        && (state != IDENTITY_DONE
            || (code <= IDENTITY_DONE_UNSUPPORTED
                && (code == IDENTITY_DONE_APPLIED) == (applied == mask)))
}

/// STATS for one VM (scope word at 32 == STATS_SCOPE_VM): the layout of `Response::encode`.
fn vm_stats_acc(c: &[u8; RSP_SIZE]) -> bool {
    hdr_acc(c)
        & VmState::from_wire(c[36]).is_some()
        & StopReason::from_wire(c[37]).is_some()
        & zero(c, 130, 136)
        & (c[156] == 0 || PowerAction::from_wire(c[156]).is_some())
        & zero(c, 157, 160)
        & zero(c, 174, 176)
        & zero(c, 180, 184)
        & identity_ok(le32(c, 192), le32(c, 196), le16(c, 200), c[202])
        & zero(c, 203, RSP_SIZE)
}

fn vm_stats_spec(c: &[u8; RSP_SIZE]) -> Response {
    let s = VmStats {
        state: VmState::from_wire(c[36]).unwrap_or(VmState::Created),
        stop_reason: StopReason::from_wire(c[37]).unwrap_or(StopReason::None),
        last_op: le16(c, 38),
        last_op_status: le32(c, 40),
        vcpu_online: le16(c, 44),
        vcpu_possible: le16(c, 46),
        tenant: le64(c, 48),
        mem_ram_bytes: le64(c, 56),
        mem_meta_bytes: le64(c, 64),
        mem_max_bytes: le64(c, 72),
        mem_possible_bytes: le64(c, 80),
        balloon_target_bytes: le64(c, 88),
        cpu_consumed_us: le64(c, 96),
        cpu_throttled: le64(c, 104),
        budget: Budget { quota_us: le32(c, 112), period_us: le32(c, 116) },
        last_op_arg: le64(c, 120),
        vcpu_target: le16(c, 128),
        mem_target_bytes: le64(c, 136),
        pci_dev: le32(c, 144),
        iommu_faults: le32(c, 148),
        console_ring: le32(c, 152),
        power_pending: PowerAction::from_wire(c[156]),
        cpu_profile: le64(c, 160),
        guest_mac: [c[168], c[169], c[170], c[171], c[172], c[173]],
        guest_ip4: [c[176], c[177], c[178], c[179]],
        stop_arg: le64(c, 184),
        identity_mask: le32(c, 192),
        identity_applied: le32(c, 196),
        identity_code: le16(c, 200),
        identity_state: c[202],
    };
    hdr_spec(c, Opcode::Stats, Body::VmStats(s))
}

/// (D) and (E) of the comment above for one body class: `$raw` the images, `$acc`/`$spec` the model.
macro_rules! canonical_split {
    ($dec:ident, $enc:ident, $raw:expr, $acc:expr, $spec:expr) => {
        /// (D): `decode` once, compared with the model (kani-light, see the comment above).
        #[kani::proof]
        #[kani::unwind(260)]
        fn $dec() {
            let raw = $raw;
            let c = canon(&raw);
            match Response::decode(&raw) {
                Ok(r) => {
                    assert!(($acc)(&c), "decode accepts only what the model accepts");
                    assert!(r == ($spec)(&c), "decode gives the model's response");
                }
                Err(_) => assert!(!($acc)(&c), "decode refuses only what the model refuses"),
            }
        }

        /// (E): `encode` of the model's response, no `decode` (kani-light, see the comment above).
        #[kani::proof]
        #[kani::unwind(260)]
        fn $enc() {
            let raw = $raw;
            let c = canon(&raw);
            kani::assume(($acc)(&c));
            assert!(($spec)(&c).encode() == c, "encode of the model's response is the image");
        }
    };
}

/// (E) for LIST with `k` >= 1 entries, split by the state of entry 0 (6 values; `list_acc` refuses
/// any other byte): in each arm `list_spec_with(c, k, s)` is `list_spec(c, k)` (see `list_spec_with`)
/// with the variant of `Body` a constant, so `encode` runs on the LIST body only. The arms cover every
/// image with `list_acc`, so this is (E) exactly.
fn list_enc_split(c: &[u8; RSP_SIZE], k: usize) {
    let chk = |s: VmState| assert!(list_spec_with(c, k, s).encode() == *c, "encode of the model's response is the image");
    match VmState::from_wire(c[40 + 16]) {
        Some(VmState::Created) => chk(VmState::Created),
        Some(VmState::Restoring) => chk(VmState::Restoring),
        Some(VmState::Running) => chk(VmState::Running),
        Some(VmState::Paused) => chk(VmState::Paused),
        Some(VmState::Snapshotting) => chk(VmState::Snapshotting),
        Some(VmState::Stopped) => chk(VmState::Stopped),
        None => panic!("list_acc refuses an undefined state"),
    }
}

/// The LIST halves: `_dec` is (D) as in `canonical_split!`; `_enc` is (E), for `k` == 0 directly (entry
/// 0 is the filler, a constant) and for `k` >= 1 through `list_enc_split`.
macro_rules! list_split {
    ($dec:ident, $enc:ident, $k:expr) => {
        /// (D) for LIST with this many entries (kani-light, see the comment above `canonical_split!`).
        #[kani::proof]
        #[kani::unwind(260)]
        fn $dec() {
            let raw = rsp_ok_count(Opcode::List, 36, $k);
            let c = canon(&raw);
            match Response::decode(&raw) {
                Ok(r) => {
                    assert!(list_acc(&c, $k), "decode accepts only what the model accepts");
                    assert!(r == list_spec(&c, $k), "decode gives the model's response");
                }
                Err(_) => assert!(!list_acc(&c, $k), "decode refuses only what the model refuses"),
            }
        }

        /// (E) for LIST with this many entries (kani-light).
        #[kani::proof]
        #[kani::unwind(260)]
        fn $enc() {
            let raw = rsp_ok_count(Opcode::List, 36, $k);
            let c = canon(&raw);
            kani::assume(list_acc(&c, $k));
            if $k == 0 {
                assert!(list_spec(&c, 0).encode() == c, "encode of the model's response is the image");
            } else {
                list_enc_split(&c, $k);
            }
        }
    };
}

list_split!(rcs_list_0_dec, rcs_list_0_enc, 0);
list_split!(rcs_list_1_dec, rcs_list_1_enc, 1);
list_split!(rcs_list_2_dec, rcs_list_2_enc, 2);
list_split!(rcs_list_3_dec, rcs_list_3_enc, 3);
list_split!(rcs_list_4_dec, rcs_list_4_enc, 4);
list_split!(rcs_list_5_dec, rcs_list_5_enc, 5);
list_split!(rcs_list_6_dec, rcs_list_6_enc, 6);
list_split!(rcs_list_7_dec, rcs_list_7_enc, 7);
list_split!(rcs_list_8_dec, rcs_list_8_enc, 8);
list_split!(rcs_list_9_dec, rcs_list_9_enc, 9);
canonical_split!(rcs_event_0_dec, rcs_event_0_enc, rsp_ok_count(Opcode::Event, 32, 0), |c| event_acc(c, 0), |c| event_spec(c, 0));
canonical_split!(rcs_event_1_dec, rcs_event_1_enc, rsp_ok_count(Opcode::Event, 32, 1), |c| event_acc(c, 1), |c| event_spec(c, 1));
canonical_split!(rcs_event_2_dec, rcs_event_2_enc, rsp_ok_count(Opcode::Event, 32, 2), |c| event_acc(c, 2), |c| event_spec(c, 2));
canonical_split!(rcs_event_3_dec, rcs_event_3_enc, rsp_ok_count(Opcode::Event, 32, 3), |c| event_acc(c, 3), |c| event_spec(c, 3));
canonical_split!(rcs_event_4_dec, rcs_event_4_enc, rsp_ok_count(Opcode::Event, 32, 4), |c| event_acc(c, 4), |c| event_spec(c, 4));
canonical_split!(rcs_event_5_dec, rcs_event_5_enc, rsp_ok_count(Opcode::Event, 32, 5), |c| event_acc(c, 5), |c| event_spec(c, 5));
canonical_split!(rcs_event_6_dec, rcs_event_6_enc, rsp_ok_count(Opcode::Event, 32, 6), |c| event_acc(c, 6), |c| event_spec(c, 6));
canonical_split!(rcs_stats_vm_dec, rcs_stats_vm_enc, rsp_ok_scope(STATS_SCOPE_VM), vm_stats_acc, vm_stats_spec);

/// The images `response_canonical_error`, `_no_body` and the `Ok` classes leave out: a wrong magic or
/// major version. `decode` refuses every one of them, so `response_canonical` holds on them (it says
/// nothing about a refused image). With it the classes cover every 256-byte image: `response_decode_total`.
#[kani::proof]
#[kani::unwind(260)]
fn response_bad_header_refused() {
    let raw: [u8; RSP_SIZE] = kani::any();
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    kani::assume(magic != RSP_MAGIC || wire_u16(&raw, 4) != VERSION_MAJOR);
    assert!(Response::decode(&raw).is_err());
}

/// The images the `parse_op_*` harnesses leave out: a wrong magic, a wrong major version or an
/// unknown opcode. `parse` refuses every one of them with a status other than `Ok`; that the refusal
/// survives the wire is `reject_response_roundtrip`. With the 19 `parse_op_*` harnesses (every known
/// opcode under the right magic and major) and `reject_response_roundtrip` this is exactly
/// `parse_properties` on every 256-byte image: `parse_total`, nothing weakened.
#[kani::proof]
#[kani::unwind(260)]
fn parse_header_refused() {
    let raw = any_slot();
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let major = u16::from_le_bytes([raw[4], raw[5]]);
    let opcode = u16::from_le_bytes([raw[12], raw[13]]);
    kani::assume(magic != REQ_MAGIC || major != VERSION_MAJOR || Opcode::from_wire(opcode).is_none());
    match parse(&raw) {
        Ok(_) => panic!("a request with a wrong header was accepted"),
        Err(rej) => assert!(rej.status != Status::Ok, "a refusal is never Ok"),
    }
}
