// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs of the stub resolver's answer parser (`parse_answer`, `read_name`): the bytes come
//! from a DNS server, i.e. from the internet. Bounded model checking within the stated shapes
//! (each harness says what is symbolic); the query is fixed. The loop bounds are proven
//! (unwinding assertions), so the parser terminates on every such packet.
//!
//! What is proven (registry `kani.spark-fetch.dns_read_name`): `read_name_total_3` and
//! `read_name_total_4` — `read_name` on any packet of up to 3 / 4 bytes from any offset, with
//! `String` kept from reallocating by two exact stubs. What did not fit (registry
//! `kani.spark-fetch.dns_parse`, did_not_fit): `parse_answer` — round 1 (10.12, 4 GB machines):
//! the harnesses `parse_answer_many_addresses`, `_long_chain`, `_cname_graph` over 15-25 min each;
//! round 2 (11.12, 32 GB machine, 14 GB limit): `parse_answer_records_1` / `_2` with `read_name`
//! replaced by its proven envelope get through symbolic execution in 40-80 s but CBMC runs out of
//! 14 GB while flattening the formula (also with minisat, `--arrays-uf-always` and without the
//! memory-safety checks; with no records it is verified in 5 s, so the cost is the record list and
//! the 11 rounds of the CNAME loop over heap strings). Until a bigger machine, the fuzz target
//! `fetch/core/fuzz/fuzz_targets/dns_answer.rs` covers `parse_answer`.
//!
//! ```text
//! cd fetch/core/kani && cargo kani -Z stubbing -Z unstable-options --exact --harness dns::kani_proofs::read_name_total_3 \
//!     --cbmc-args --unwindset _RNvNtCskYMDdXAJEGI_21spark_fetch_core_kani3dns9read_name.0:3
//! ```

use super::{parse_answer, read_name, Answer, Parsed, MAX_ADDRS};

/// The query: id and name as `Resolver` asks them.
const ID: u16 = 0x5a17;
const NAME: &str = "a";

/// What every outcome other than "not ours" needs: our id, the response bit, a standard query.
fn header_is_ours(p: &[u8]) -> bool {
    p.len() >= 12 && p[0] == (ID >> 8) as u8 && p[1] == ID as u8 && p[2] & 0x80 != 0 && (p[2] >> 3) & 0x0f == 0
}

fn check_outcome(p: &[u8]) {
    match parse_answer(p, ID, NAME) {
        Parsed::NotOurs => {}
        Parsed::Answer(Answer::Addrs(a), _) => {
            assert!(header_is_ours(p));
            assert!(!a.is_empty() && a.len() <= MAX_ADDRS);
            let mut i = 0;
            while i < a.len() {
                let mut j = i + 1;
                while j < a.len() {
                    assert!(a[i] != a[j]);
                    j += 1;
                }
                i += 1;
            }
        }
        Parsed::Answer(_, _) | Parsed::ServerFail => {
            assert!(header_is_ours(p));
        }
    }
}

/// Header and question as `Resolver` gets them: our id, the flags symbolic (QR/opcode/TC/RCODE
/// any), one question for our name, `R` answer records claimed. The count and the records' class
/// (IN) are fixed: with them symbolic the record list gets a symbolic length and CBMC did not
/// finish in 17 min on 4 GB (a wrong count or another class only drops records — fuzz-covered).
fn packet<const N: usize>(r: usize) -> [u8; N] {
    let mut p = [0u8; N];
    p[0] = (ID >> 8) as u8;
    p[1] = ID as u8;
    p[2] = kani::any();
    p[3] = kani::any();
    p[5] = 1; // one question
    p[7] = r as u8;
    p[12..19].copy_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
    p
}

/// One 16-byte record at `at`: owner a compression pointer to `owner_at`, type and TTL symbolic,
/// class IN, data length 4, the data a one-letter name `[1, l, 0, x]` (l, x symbolic) — both a
/// CNAME target `l` and an A record's address `1.l.0.x`.
fn record(p: &mut [u8], at: usize, owner_at: u8) {
    p[at] = 0xc0;
    p[at + 1] = owner_at;
    p[at + 2] = kani::any(); // type
    p[at + 3] = kani::any();
    p[at + 5] = 1; // class IN
    let mut k = 6;
    while k < 10 {
        p[at + k] = kani::any(); // TTL
        k += 1;
    }
    p[at + 11] = 4;
    p[at + 12] = 1;
    p[at + 13] = kani::any();
    p[at + 15] = kani::any();
}

/// 10 records for our name: type, TTL and all four data bytes symbolic (any mix of A records,
/// duplicate addresses and other types; a CNAME's target is the other harnesses' case, so type 5
/// is left out here). The answer is ours, has 1..=MAX_ADDRS distinct addresses although up to 10
/// A records come, and the parser terminates.
#[kani::proof]
#[kani::unwind(12)]
fn parse_answer_many_addresses() {
    const R: usize = 10;
    let mut p = packet::<{ 19 + 16 * R }>(R);
    let mut r = 0;
    while r < R {
        let at = 19 + 16 * r;
        p[at] = 0xc0;
        p[at + 1] = 12;
        let typ: u16 = kani::any();
        kani::assume(typ != 5);
        p[at + 2..at + 4].copy_from_slice(&typ.to_be_bytes());
        p[at + 5] = 1; // class IN
        let mut k = 6;
        while k < 10 {
            p[at + k] = kani::any(); // TTL
            k += 1;
        }
        p[at + 11] = 4;
        let mut k = 12;
        while k < 16 {
            p[at + k] = kani::any();
            k += 1;
        }
        r += 1;
    }
    check_outcome(&p);
}

/// A chain longer than MAX_CNAME: record k is owned by record k-1's data (record 0 by our name),
/// 10 records, every type, TTL and name letter symbolic. Covers the CNAME limit and chains that
/// end, break or loop back (equal letters) anywhere along it, with A records anywhere.
#[kani::proof]
#[kani::unwind(12)]
fn parse_answer_long_chain() {
    const R: usize = 10;
    let mut p = packet::<{ 19 + 16 * R }>(R);
    let mut r = 0;
    while r < R {
        let owner_at = if r == 0 { 12 } else { (19 + 16 * (r - 1) + 12) as u8 };
        record(&mut p, 19 + 16 * r, owner_at);
        r += 1;
    }
    check_outcome(&p);
}

/// Any graph of CNAME links among our name and 3 records: each owner is a pointer either to our
/// name or to the data (a one-letter name) of any record; types, TTLs and letters symbolic.
/// Covers branches, self-loops and cycles, and A records at any point.
#[kani::proof]
#[kani::unwind(11)]
fn parse_answer_cname_graph() {
    const R: usize = 3;
    let mut p = packet::<{ 19 + 16 * R }>(R);
    let mut r = 0;
    while r < R {
        let owner: u8 = kani::any();
        kani::assume((owner as usize) <= R);
        let owner_at = if owner == 0 { 12 } else { (19 + 16 * (owner as usize - 1) + 12) as u8 };
        record(&mut p, 19 + 16 * r, owner_at);
        r += 1;
    }
    check_outcome(&p);
}

// ---- Round 2 (11.12): the same claims without the library code that did not fit ----
//
// What did not fit above is not our logic but `String`'s growth (a reallocation per pushed
// byte, each a new symbolic heap object) and its symbolic bytes inside `read_name`, multiplied by
// the 33 rounds a pointer loop
// takes. So: `read_name` is checked on its own with `String` kept from reallocating (two exact
// stubs below), and `parse_answer` is checked with `read_name` replaced by its proven envelope.

/// Room for any name `read_name` can build: it refuses one over 255 bytes right after the label
/// that made it so, and a label adds at most 1 + 63 * 2 bytes (a byte >= 0x80 is pushed as a
/// 2-byte char).
const NAME_ROOM: usize = 255 + 1 + 63 * 2;

/// `String::new` for [`read_name_total`]: an empty string over a buffer of [`NAME_ROOM`] `x`
/// bytes, so [`string_push_length`] can grow it without writing or reallocating.
fn string_new_with_room() -> alloc::string::String {
    const ROOM: [u8; NAME_ROOM] = [b'x'; NAME_ROOM];
    let mut v = alloc::vec::Vec::from(&ROOM[..]);
    // SAFETY: the bytes stay in the buffer (ASCII), the length goes back to 0.
    unsafe { v.set_len(0) };
    // SAFETY: empty, so UTF-8.
    unsafe { alloc::string::String::from_utf8_unchecked(v) }
}

/// `String::push` for [`read_name_total`]: the string grows by the char's UTF-8 length, as the
/// real one, but its bytes stay `x`. `read_name` looks at the name it builds only through
/// `is_empty` and `len` (it never reads the bytes back), so its control flow and the `end` and
/// name length it returns are exactly the real ones; only the name's letters differ, and the
/// property checked here is about lengths. The room is asserted (no reallocation to model).
fn string_push_length(s: &mut alloc::string::String, ch: char) {
    let n = ch.len_utf8();
    // SAFETY: the bytes up to the capacity are `x` (string_new_with_room), so the string stays
    // UTF-8; len + n is within the capacity (asserted).
    let v = unsafe { s.as_mut_vec() };
    let len = v.len();
    assert!(len + n <= v.capacity(), "the push stub is exact only without a reallocation");
    unsafe { v.set_len(len + n) };
}

/// `read_name` on any packet of up to N bytes from any offset: no panic, terminates (unwinding
/// assertions), and when it reads a name, the name is at most 255 bytes and the bytes after it
/// start strictly after `at` and inside the packet, right after the pointer if the name starts
/// with one. That is the envelope [`read_name_envelope`] stands on in the `parse_answer` proofs.
macro_rules! read_name_total {
    ($name:ident, $n:expr, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(alloc::string::String::new, string_new_with_room)]
        #[kani::stub(alloc::string::String::push, string_push_length)]
        fn $name() {
            let buf: [u8; $n] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= $n);
            let at: usize = kani::any();
            kani::assume(at <= $n);
            if let Some((name, end)) = read_name(&buf[..len], at) {
                assert!(name.len() <= 255);
                assert!(at < end && end <= len);
                // a name that starts with a compression pointer ends right after it
                if buf[at] >= 0xc0 {
                    assert!(end == at + 2);
                }
                kani::cover!(name.len() > 2, "a name of several labels");
            }
        }
    };
}
read_name_total!(read_name_total_3, 3, 36);
read_name_total!(read_name_total_4, 4, 70);

/// How many names `read_name_envelope` chooses from: our name and as many others as there are
/// `read_name` calls in a harness (the question, one per owner, one per CNAME target).
const NAMES: u8 = 24;

/// `read_name` replaced by its envelope (`-Z stubbing`) in the `parse_answer` proofs: either
/// `None`, or one of [`NAMES`] one-letter names (`a`, ours, to `x`) and an end inside the packet:
/// `at + 2` if the name starts with a compression pointer, else any end with `at < end <= p.len()`.
///
/// Why this covers the real function: `read_name_total_N` proves the end in that range (on up to
/// N bytes; on any length it follows from the code: every `Some` ends at `at + 1` of a zero byte
/// or at the `at + 2` saved at the first pointer, each just read by `p.get`). The name:
/// `parse_inner` uses names only by `==` (with ours and with each other) and `clone`, never their
/// bytes, and its answer holds no name; so what a packet's names are matters only as which of
/// them are equal, and with at least as many distinct names as calls every such pattern is among
/// the stub's answers. So the stub answers everything the real one does (and more: names
/// unrelated to the bytes), and a safety property proven with it holds for the real one.
fn read_name_envelope(p: &[u8], at: usize) -> Option<(alloc::string::String, usize)> {
    if kani::any() {
        return None;
    }
    let end: usize = if at < p.len() && p[at] >= 0xc0 { at + 2 } else { kani::any() };
    kani::assume(at < end && end <= p.len());
    // the letter symbolic, the length fixed (a table of names would make the lengths symbolic)
    let k: u8 = kani::any();
    kani::assume(k < NAMES);
    let letter = [NAME.as_bytes()[0] + k];
    // SAFETY: an ASCII letter.
    Some((alloc::string::String::from(unsafe { core::str::from_utf8_unchecked(&letter) }), end))
}

/// `Vec::new` in the `parse_answer` proofs: the same empty vector with room for 4 elements
/// (capacity is not observable by `parse_inner`), so for up to 4 records the record list and the
/// address list never reallocate in the model (each reallocation is a new heap object CBMC has to
/// track); a fifth push would still work, `with_capacity` is only where the vector starts.
fn vec_new_with_room_4<T>() -> alloc::vec::Vec<T> {
    alloc::vec::Vec::with_capacity(4)
}

/// R records after a question, at fixed offsets (with `read_name` by its envelope, a name that is
/// a compression pointer ends right after it, so the owners and the question are written as
/// pointers — where they point is the envelope's choice, any name). Our id; flags, the pointers'
/// low bytes, every record's type and TTL and its 4 data bytes symbolic; class IN and data length
/// 4 fixed (with the class symbolic the record list gets a symbolic length and CBMC does not get
/// through the string comparisons; a record of another class is skipped by `continue`, an A
/// record of another length by `data.len() == 4`). Covers up to R A records
/// for any mix of names (so more than MAX_ADDRS for ours, duplicates), and CNAME chains of any
/// shape among R records (longer than MAX_CNAME, branches, loops).
///
/// Did not fit (11.12, 32 GB machine, `ulimit -v` 14 GB): R = 1 and R = 2 run out of memory in
/// CBMC's propositional reduction after 40-80 s of symbolic execution (registry
/// `kani.spark-fetch.dns_parse`). Kept for a bigger machine; run with the library loops over the
/// record and address lists bounded to R + 1 (`--unwindset`, see the registry).
macro_rules! parse_answer_records {
    ($name:ident, $r:expr, $unwind:literal) => {
        #[kani::proof]
        #[kani::unwind($unwind)]
        #[kani::stub(super::read_name, read_name_envelope)]
        #[kani::stub(alloc::vec::Vec::new, vec_new_with_room_4)]
        fn $name() {
            const R: usize = $r;
            let mut p = [0u8; 18 + 16 * R];
            p[0] = (ID >> 8) as u8;
            p[1] = ID as u8;
            p[2] = kani::any();
            p[3] = kani::any();
            p[5] = 1; // one question
            p[7] = R as u8;
            p[12] = 0xc0;
            p[13] = kani::any();
            p[14..18].copy_from_slice(&[0, 1, 0, 1]); // A, IN
            let mut r = 0;
            while r < R {
                let at = 18 + 16 * r;
                p[at] = 0xc0;
                p[at + 1] = kani::any();
                p[at + 2] = kani::any(); // type
                p[at + 3] = kani::any();
                p[at + 5] = 1; // class IN
                let mut k = 6;
                while k < 10 {
                    p[at + k] = kani::any(); // TTL
                    k += 1;
                }
                p[at + 11] = 4;
                let mut k = 12;
                while k < 16 {
                    p[at + k] = kani::any();
                    k += 1;
                }
                r += 1;
            }
            check_outcome(&p);
        }
    };
}
parse_answer_records!(parse_answer_records_1, 1, 11);
parse_answer_records!(parse_answer_records_2, 2, 11);
