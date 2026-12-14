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
                    assert!(!same_ip(a[i], a[j]));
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

// ---- Round 3 (13.12): modular proof of `parse_inner` = `record` + `chain` (the record loop and
// the CNAME chain moved into those two functions, behaviour unchanged). Each part is proved
// against its specification below; the composition harness replaces the parts by the same
// specifications (`-Z stubbing`). One text per specification: the part's proof asserts it, the
// stub assumes it. (Kani 0.68 function contracts would need `kani::Arbitrary` for the returned
// `Parsed` / `Rec`, which hold `Vec` and `String`: composition by hand.)

use super::{add_addr, addrs_of, chain, cname_of, record as read_record, Rec};
use core::net::Ipv4Addr;

/// Two addresses are equal: as their 32-bit numbers (the same as `==`, [`same_ip_is_eq`]; `==`
/// compares the four bytes with `memcmp`, whose model made every formula with addresses in a list
/// too big for 14 GB).
fn same_ip(a: core::net::Ipv4Addr, b: core::net::Ipv4Addr) -> bool {
    u32::from(a) == u32::from(b)
}

/// [`same_ip`] is `==` on any two addresses.
#[kani::proof]
#[kani::unwind(6)]
fn same_ip_is_eq() {
    let (x, y): ([u8; 4], [u8; 4]) = (kani::any(), kani::any());
    let (a, b) = (core::net::Ipv4Addr::from(x), core::net::Ipv4Addr::from(y));
    assert!((a == b) == same_ip(a, b));
}

/// Every two addresses differ.
fn distinct(a: &[core::net::Ipv4Addr]) -> bool {
    let mut i = 0;
    while i < a.len() {
        let mut j = i + 1;
        while j < a.len() {
            if same_ip(a[i], a[j]) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// What `chain` promises, for any records and any name: the addresses of the name (through
/// CNAMEs) — 1..=MAX_ADDRS of them, all different — or "no data" with the TTL `u32::MAX`.
fn chain_spec(r: &Parsed) -> bool {
    match r {
        Parsed::Answer(Answer::Addrs(a), _) => !a.is_empty() && a.len() <= MAX_ADDRS && distinct(a),
        Parsed::Answer(Answer::NoData, t) => *t == u32::MAX,
        _ => false,
    }
}

/// What `record` promises on a packet of `len` bytes, read at `at`: nothing read, or the next
/// record starts at least [`RECORD_MIN`] bytes after `at` and inside the packet (or right at its
/// end).
fn record_spec(len: usize, at: usize, r: &Option<(Option<Rec>, usize)>) -> bool {
    match r {
        None => true,
        Some((_, next)) => at + RECORD_MIN <= *next && *next <= len,
    }
}

/// The least size of a record: a name of at least one byte, then type, class, TTL and data length
/// (10 bytes). In a packet of [`PACKET`] bytes after a question there is room for at most four.
const RECORD_MIN: usize = 11;

/// How many records the parts' harnesses take at most (`records_NN`: every number up to it). With
/// 8, 9 and 10 records CBMC ran out of memory (14 GB) on 14.12.
const CHAIN_RECS: usize = 7;

/// A record for the parts' harnesses: owner one of [`NAMES`] one-letter names (`a` is ours), any
/// type (A = 1, CNAME = 5 or another) and TTL, data of any 0..=5 bytes, a CNAME target (any of the
/// names) or none. `addrs_of` and `cname_of` look at names only by `==` (so any pattern of equal
/// names among the records is covered), at data only through `len` and the four bytes of an A
/// record.
fn any_rec() -> Rec {
    let letter = |k: u8| {
        kani::assume(k < NAMES);
        let l = [NAME.as_bytes()[0] + k];
        // SAFETY: an ASCII letter.
        alloc::string::String::from(unsafe { core::str::from_utf8_unchecked(&l) })
    };
    let owner = letter(kani::any());
    let data: [u8; 5] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= 5);
    let target = if kani::any() { Some(letter(kani::any())) } else { None };
    (owner, kani::any(), kani::any(), data[..n].to_vec(), target)
}

/// What `add_addr` keeps and `addrs_of` returns: at most MAX_ADDRS addresses, all different.
fn addrs_ok(a: &[Ipv4Addr]) -> bool {
    a.len() <= MAX_ADDRS && distinct(a)
}

/// `v` emptied and refilled with any list [`addrs_ok`] allows (its capacity kept).
fn refill_addrs_ok(v: &mut alloc::vec::Vec<Ipv4Addr>) {
    let a: [[u8; 4]; MAX_ADDRS] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= MAX_ADDRS);
    v.clear();
    let mut i = 0;
    while i < n {
        v.push(Ipv4Addr::from(a[i]));
        i += 1;
    }
    kani::assume(distinct(v));
}

/// `Vec::new` in [`addrs_of`]: room for more than MAX_ADDRS addresses from the start (capacity is
/// not observable by `addrs_of` and `add_addr`), so the model has no reallocation in it.
fn vec_new_with_room_chain<T>() -> alloc::vec::Vec<T> {
    alloc::vec::Vec::with_capacity(MAX_ADDRS + 1)
}

/// `<[T]>::contains` for `T = Ipv4Addr` (asserted: in `add_addr` only the address list) as a plain
/// scan with [`same_ip`] — core's `contains` ([`contains_scan_is_contains`]).
fn contains_scan<T: PartialEq + 'static>(s: &[T], x: &T) -> bool {
    assert!(core::any::TypeId::of::<T>() == core::any::TypeId::of::<core::net::Ipv4Addr>(), "the stub is for addresses");
    // SAFETY: T is Ipv4Addr (asserted).
    let (s, x): (&[core::net::Ipv4Addr], core::net::Ipv4Addr) = unsafe { (core::slice::from_raw_parts(s.as_ptr().cast(), s.len()), *(x as *const T).cast()) };
    let mut i = 0;
    while i < s.len() {
        if same_ip(s[i], x) {
            return true;
        }
        i += 1;
    }
    false
}

/// The scan is core's `contains` on any list of up to 3 addresses and any address (beyond, both
/// are the same loop: core's `contains` for a non-byte `T` is `iter().any(|e| *e == *x)`).
#[kani::proof]
#[kani::unwind(6)]
fn contains_scan_is_contains() {
    let a: [[u8; 4]; 3] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= 3);
    let v = a.map(|b| core::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]));
    let x: [u8; 4] = kani::any();
    let x = core::net::Ipv4Addr::new(x[0], x[1], x[2], x[3]);
    assert!(v[..n].contains(&x) == contains_scan(&v[..n], &x));
}

/// `add_addr` — one address into the list — on any list [`addrs_ok`] allows and any address: the
/// list still meets [`addrs_ok`] (the cap, MAX_ADDRS, and no address twice).
#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(<[core::net::Ipv4Addr]>::contains, contains_scan)]
fn add_addr_meets_its_spec() {
    let mut v = alloc::vec::Vec::with_capacity(MAX_ADDRS + 1);
    refill_addrs_ok(&mut v);
    let ip = Ipv4Addr::from(kani::any::<[u8; 4]>());
    add_addr(&mut v, ip);
    assert!(addrs_ok(&v));
    kani::cover!(v.len() == MAX_ADDRS, "the cap reached");
    core::mem::forget(v);
}

/// `add_addr` in [`records_meet_their_specs`]: from a list [`addrs_ok`] allows (asserted — so the
/// harness also checks `addrs_of` calls it only on such lists), any list it allows.
fn add_addr_by_spec(addrs: &mut alloc::vec::Vec<Ipv4Addr>, _ip: Ipv4Addr) {
    assert!(addrs_ok(addrs), "add_addr is proven from addrs_ok");
    refill_addrs_ok(addrs);
}

/// `addrs_of` and `cname_of` on any list of exactly `k` records ([`any_rec`]: any mix of A, CNAME
/// and other records for any names) and any one-letter name: no panic, they end (unwinding
/// assertions), and `addrs_of` meets [`addrs_ok`], with `add_addr` by its proven specification
/// ([`add_addr_meets_its_spec`]). The harnesses `records_00`..`records_07` take every length
/// 0..=[`CHAIN_RECS`], each fixed. Run with CBMC's `memcmp` loop bounded to 5 (`--unwindset
/// memcmp.0:5`, the unwinding assertion stays: names are one letter; without it every name
/// comparison unwinds `memcmp` to the harness bound — a name's length is read through the heap).
fn records_meet_their_specs(k: usize) {
    let mut recs = alloc::vec::Vec::with_capacity(k);
    let mut i = 0;
    while i < k {
        recs.push(any_rec());
        i += 1;
    }
    let c: u8 = kani::any();
    kani::assume(c < NAMES);
    let cb = [NAME.as_bytes()[0] + c];
    // SAFETY: an ASCII letter.
    let cur = unsafe { core::str::from_utf8_unchecked(&cb) };
    let (a, _) = addrs_of(&recs, cur);
    assert!(addrs_ok(&a));
    let next = cname_of(&recs, cur);
    kani::cover!(next.is_some(), "a CNAME followed");
    core::mem::forget((recs, a));
}

/// Unwinding: `k + 1` for the record loops, MAX_ADDRS + 1 for the address lists (10 covers both).
macro_rules! records {
    ($($name:ident $k:literal $u:literal;)*) => {$(
        #[kani::proof]
        #[kani::unwind($u)]
        #[kani::stub(alloc::vec::Vec::new, vec_new_with_room_chain)]
        #[kani::stub(super::add_addr, add_addr_by_spec)]
        fn $name() {
            records_meet_their_specs($k);
        }
    )*};
}
records! {
    records_00 0 10; records_01 1 10; records_02 2 10; records_03 3 10; records_04 4 10;
    records_05 5 10; records_06 6 10; records_07 7 10;
}

/// `addrs_of` in [`chain_by_parts`]: any answer [`addrs_ok`] allows, any TTL.
fn addrs_of_by_spec(_recs: &[Rec], _cur: &str) -> (alloc::vec::Vec<Ipv4Addr>, u32) {
    let mut v = alloc::vec::Vec::with_capacity(MAX_ADDRS);
    refill_addrs_ok(&mut v);
    (v, kani::any())
}

/// `cname_of` in [`chain_by_parts`]: none, or any one-letter name and any TTL (proven: no panic,
/// [`records_meet_their_specs`]; `chain` passes the name only back to `addrs_of` and `cname_of`).
fn cname_of_by_spec<'a>(_recs: &'a [Rec], _cur: &str) -> Option<(&'a str, u32)> {
    const LETTERS: &str = "abcdefghijklmnopqrstuvwx";
    if kani::any() {
        let i: usize = kani::any();
        kani::assume(i < LETTERS.len());
        Some((&LETTERS[i..i + 1], kani::any()))
    } else {
        None
    }
}

/// `chain` — the CNAME chain from our name to its A records, all MAX_CNAME + 1 steps — with
/// `addrs_of` and `cname_of` by their proven specifications ([`records_meet_their_specs`]):
/// no panic, it ends, and it meets [`chain_spec`]. The stubs hold for any records, and `chain`
/// itself reads the records only through them, so this holds for any number of records (the list
/// given is empty: nothing reads it).
#[kani::proof]
#[kani::unwind(11)]
#[kani::stub(super::addrs_of, addrs_of_by_spec)]
#[kani::stub(super::cname_of, cname_of_by_spec)]
fn chain_by_parts() {
    let recs: alloc::vec::Vec<Rec> = alloc::vec::Vec::new();
    let r = chain(&recs, NAME);
    assert!(chain_spec(&r));
    kani::cover!(matches!(&r, Parsed::Answer(Answer::NoData, _)), "no data");
    kani::cover!(matches!(&r, Parsed::Answer(Answer::Addrs(a), _) if a.len() == MAX_ADDRS), "the cap reached");
    core::mem::forget(r);
}

/// How long a packet [`record_meets_its_spec`] and [`parse_answer_by_parts`] take (any length up
/// to it).
const PACKET: usize = 64;

/// `record` — one answer record — on any packet of up to [`PACKET`] bytes, from any offset, with
/// `read_name` by its proven envelope ([`read_name_envelope`]): no panic, and it meets
/// [`record_spec`].
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(super::read_name, read_name_envelope)]
fn record_meets_its_spec() {
    let buf: [u8; PACKET] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= PACKET);
    let at: usize = kani::any();
    let r = read_record(&buf[..len], at);
    assert!(record_spec(len, at, &r));
}

/// `record` in [`parse_answer_by_parts`]: any answer [`record_spec`] allows. The record itself is
/// a placeholder (empty names and data, type and TTL any): the only reader of the record list is
/// `chain`, which there is [`chain_by_spec`] and does not look at it.
fn record_by_spec(p: &[u8], at: usize) -> Option<(Option<Rec>, usize)> {
    let r = if kani::any() {
        None
    } else {
        let rec = if kani::any() {
            // capacity 0: no heap object (`Vec::new` is stubbed with room in this harness)
            Some((alloc::string::String::with_capacity(0), kani::any(), kani::any(), alloc::vec::Vec::with_capacity(0), None))
        } else {
            None
        };
        Some((rec, kani::any()))
    };
    kani::assume(record_spec(p.len(), at, &r));
    r
}

/// `Vec::push` in [`parse_answer_by_parts`]: `push` when there is room — write the element at
/// `len`, `len + 1` — and a failed check if there is none. With room for 4 records
/// ([`vec_new_with_room_4`]) and at most four that fit ([`RECORD_MIN`]) the check holds, and the
/// proof checks it; nothing is assumed. Why: in `push` CBMC cannot see that the "grow" branch
/// never runs (the list's length is symbolic after the loop's branches), and every grow is a new
/// heap object with a copy of the old one — 1.3 GB for 2 records, over 14 GB for 3
/// (spark-kani-tmp, 14.12).
fn push_in_room<T, A: core::alloc::Allocator>(v: &mut alloc::vec::Vec<T, A>, x: T) {
    let n = v.len();
    assert!(n < v.capacity(), "push_in_room: no room");
    // SAFETY: n < capacity, so the slot is inside the allocation and not initialised yet.
    unsafe {
        v.as_mut_ptr().add(n).write(x);
        v.set_len(n + 1);
    }
}

/// What [`chain_by_spec`] last returned: the address list's place and length (or `NO_CHAIN` for
/// "no data") and the TTL. [`parse_answer_by_parts`] checks that `parse_answer` hands exactly
/// that on.
static mut CHAIN_OUT: (usize, usize, u32) = (0, 0, 0);
const NO_CHAIN: usize = usize::MAX;

/// `chain` in [`parse_answer_by_parts`]: "no data" with any TTL, or any 0..=MAX_ADDRS addresses
/// with any TTL — a superset of what `chain` returns (its own property, [`chain_spec`], is proven
/// by [`chain_by_parts`] and is not assumed here). It records what it returned in [`CHAIN_OUT`].
fn chain_by_spec(_recs: &[Rec], _name: &str) -> Parsed {
    let ttl: u32 = kani::any();
    if kani::any() {
        unsafe { CHAIN_OUT = (NO_CHAIN, 0, ttl) };
        Parsed::Answer(Answer::NoData, ttl)
    } else {
        // any addresses without a per-element loop: an address is its four octets, every bit
        // pattern is one (the size is checked by the compiler)
        let raw: [u8; 4 * MAX_ADDRS] = kani::any();
        let a: [core::net::Ipv4Addr; MAX_ADDRS] = unsafe { core::mem::transmute(raw) };
        let n: usize = kani::any();
        kani::assume(n <= MAX_ADDRS);
        let v = a[..n].to_vec();
        unsafe { CHAIN_OUT = (v.as_ptr() as usize, v.len(), ttl) };
        Parsed::Answer(Answer::Addrs(v), ttl)
    }
}

/// `parse_answer` on any packet of up to [`PACKET`] bytes (every byte symbolic: id, flags,
/// counts — any answer count; at most four records fit, each at least [`RECORD_MIN`] bytes by
/// [`record_spec`], and the unwinding assertions (bound 6) check that —, question, records), with
/// `read_name` by its proven envelope, `record` and `chain` by their proven specifications and
/// `Vec::push` by [`push_in_room`]
/// ([`record_meets_its_spec`], [`chain_by_parts`]): no panic, it ends, an answer other than "not
/// ours" only with our id, the response bit and a standard query, and an address list only as
/// `chain` returned it — the same list (place and length) and TTL. With [`chain_by_parts`] (1..=
/// MAX_ADDRS addresses, all different) that is [`check_outcome`]'s property for any packet.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::read_name, read_name_envelope)]
#[kani::stub(super::record, record_by_spec)]
#[kani::stub(super::chain, chain_by_spec)]
#[kani::stub(alloc::vec::Vec::new, vec_new_with_room_4)]
#[kani::stub(alloc::vec::Vec::push, push_in_room)]
fn parse_answer_by_parts() {
    let buf: [u8; PACKET] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= PACKET);
    let p = &buf[..len];
    let r = parse_answer(p, ID, NAME);
    match &r {
        Parsed::NotOurs => {}
        Parsed::Answer(Answer::Addrs(a), ttl) => {
            assert!(header_is_ours(p));
            let (at, n, t) = unsafe { CHAIN_OUT };
            assert!(at != NO_CHAIN && a.as_ptr() as usize == at && a.len() == n && *ttl == t);
        }
        Parsed::Answer(Answer::NoData, ttl) => {
            assert!(header_is_ours(p));
            let (at, _, t) = unsafe { CHAIN_OUT };
            // "no data" comes only from `chain` (with its TTL)
            assert!(at == NO_CHAIN && *ttl == t);
        }
        Parsed::Answer(_, _) | Parsed::ServerFail => {
            assert!(header_is_ours(p));
        }
    }
    kani::cover!(matches!(&r, Parsed::Answer(Answer::Addrs(_), _)), "addresses");
    kani::cover!(matches!(&r, Parsed::Answer(Answer::NoData, _)), "no data");
    core::mem::forget(r);
}
