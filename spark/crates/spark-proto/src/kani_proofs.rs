// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs of the parsers that read bytes from the other side of a wall (bounded model
//! checking: every input up to the stated sizes, not samples): the frame header the broker reads
//! from the gateway's stream, the hand-written readers the manager applies to a cell's output,
//! the encoders the manager uses for a cell's input, and the bound of a message in parts. Run one
//! at a time:
//!
//! ```text
//! cargo kani -p spark-proto --exact --harness kani_proofs::frame_len_is_decode_s_header -Z stubbing
//! cargo kani -p spark-proto --exact --harness kani_proofs::done_head_reads_any_cell_bytes
//! cargo kani -p spark-proto --exact --harness kani_proofs::done_head_finds_the_body_of_a_real_done
//! cargo kani -p spark-proto --exact --harness kani_proofs::fetch_call_reads_any_cell_bytes -Z stubbing
//!     (and `-Z unstable-options --cbmc-args --unwindset` for the header list: formal/REGISTRY.toml)
//! cargo kani -p spark-proto --exact --harness kani_proofs::request_bearer_reads_any_typed_head -Z stubbing
//!     (and `-Z unstable-options --cbmc-args --unwindset` for the header list: formal/REGISTRY.toml)
//! cargo kani -p spark-proto --exact --harness kani_proofs::request_bearer_reads_any_json_head -Z stubbing
//! cargo kani -p spark-proto --exact --harness kani_proofs::piece_in_is_the_enum
//! cargo kani -p spark-proto --exact --harness kani_proofs::part_in_is_the_enum
//! cargo kani -p spark-proto --exact --harness kani_proofs::part_out_is_the_enum
//! cargo kani -p spark-proto --exact --harness kani_proofs::assembly_never_takes_more_than_its_limit
//! ```

use crate::cell::{self, CellIn, CellOut};
use crate::cont::{Assembly, Push};
use crate::{
    DecodeError, Frame, MAX_FRAME, Outcome, ReqHead, Usage, decode, frame_len, request_bearer,
};
use alloc::string::String;
use alloc::vec::Vec;

/// `N` bytes, the first `n` of them the input (`n` is any value up to `N`).
fn bytes<const N: usize>() -> ([u8; N], usize) {
    let b: [u8; N] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= N);
    (b, n)
}

/// `T` may be `U`: the same size. A constant once `T` is known, so the model checker drops the
/// branch not taken (a comparison of type names is not folded, and the real decoding of a whole
/// `Frame` in the branch not taken ran out of 14 GB); [`decoded`] then asserts that `T` is `U`.
fn is<T, U>() -> bool {
    core::mem::size_of::<T>() == core::mem::size_of::<U>()
}

/// A `T` (which is `U`: asserted by type name, so a type of the same size that is not `U` fails
/// the proof, never passes) decoded by postcard's own code from `enc`, the encoding of the value
/// a stub gives. The decoding must succeed (asserted: a stub never gives nothing).
fn decoded<'a, T: serde::Deserialize<'a>, U>(enc: &'a [u8]) -> T {
    assert!(
        core::any::type_name::<T>() == core::any::type_name::<U>(),
        "the stub's type is the one it stands for"
    );
    let mut de = postcard::Deserializer::from_bytes(enc);
    match T::deserialize(&mut de) {
        Ok(t) => t,
        Err(_) => panic!("a stub's value decodes"),
    }
}

macro_rules! any_only {
    () => {
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option
            unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
        }
    };
}

/// The parts of a stub's [`ReqHead`], for serde's derived code to build it from (as a sequence:
/// method, url, list of pairs). Each part has its own deserializer type, so the model checker knows
/// at every step which one it has and never enters serde's error paths (they format the string
/// with `Debug` and its Unicode tables). (Values made by a cast, or decoded from a buffer with
/// symbolic bytes, lost the length of the list of headers, and the formula ran out of 14 GB.)
struct HeadDe {
    /// The value of its one `authorization` header, or no header.
    auth: Option<String>,
}
struct StrDe(String);
/// The empty string, as a literal (the method and url of a stub's head: `request_bearer` and the
/// fetch readers never look at them; a `String` there reached serde's error message in a branch
/// not taken, and its formatting was unwound over a string the checker did not know was empty).
struct EmptyDe;

/// The header name `authorization`, as a literal.
struct AuthDe;

impl<'de> serde::Deserializer<'de> for AuthDe {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, w: W) -> Result<W::Value, DeErr> {
        w.visit_str("authorization")
    }
    any_only!();
}

impl<'de> serde::Deserializer<'de> for EmptyDe {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, w: W) -> Result<W::Value, DeErr> {
        w.visit_str("")
    }
    any_only!();
}
struct PairDe(String);
struct ListDe(Option<String>);

/// The error of the stub deserializers: no message. (serde builds its messages with `fmt::write`,
/// whose calls through `dyn` the model checker resolves to every formatter there is, `str`'s
/// `Debug` with its Unicode tables among them; the stub's building never fails anyway — asserted.)
#[derive(Debug)]
struct DeErr;

impl core::fmt::Display for DeErr {
    fn fmt(&self, _f: &mut core::fmt::Formatter) -> core::fmt::Result {
        Ok(())
    }
}

impl serde::de::StdError for DeErr {}

impl serde::de::Error for DeErr {
    fn custom<M: core::fmt::Display>(_msg: M) -> Self {
        DeErr
    }
}

impl<'de> serde::Deserializer<'de> for StrDe {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, w: W) -> Result<W::Value, DeErr> {
        w.visit_string(self.0)
    }
    any_only!();
}

/// No part: a deserializer that cannot exist, for the empty places of a [`Seq`] (a `None` of a
/// string deserializer there would let the model checker hand a symbolic string to a visitor that
/// expects a list, and format it in serde's error message).
enum Never {}

impl<'de> serde::Deserializer<'de> for Never {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, _w: W) -> Result<W::Value, DeErr> {
        match self {}
    }
    any_only!();
}

/// A sequence of up to three parts, given in order.
struct Seq<A, B, C>(Option<A>, Option<B>, Option<C>);

impl<'de, A, B, C> serde::de::SeqAccess<'de> for Seq<A, B, C>
where
    A: serde::Deserializer<'de, Error = DeErr>,
    B: serde::Deserializer<'de, Error = DeErr>,
    C: serde::Deserializer<'de, Error = DeErr>,
{
    type Error = DeErr;
    fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, DeErr> {
        if let Some(a) = self.0.take() {
            return seed.deserialize(a).map(Some);
        }
        if let Some(b) = self.1.take() {
            return seed.deserialize(b).map(Some);
        }
        if let Some(c) = self.2.take() {
            return seed.deserialize(c).map(Some);
        }
        Ok(None)
    }
}

impl<'de> serde::Deserializer<'de> for PairDe {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, w: W) -> Result<W::Value, DeErr> {
        w.visit_seq(Seq(Some(AuthDe), Some(StrDe(self.0)), None::<Never>))
    }
    any_only!();
}

impl<'de> serde::Deserializer<'de> for ListDe {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, w: W) -> Result<W::Value, DeErr> {
        w.visit_seq(Seq(self.0.map(PairDe), None::<Never>, None::<Never>))
    }
    any_only!();
}

impl<'de> serde::Deserializer<'de> for HeadDe {
    type Error = DeErr;
    fn deserialize_any<W: serde::de::Visitor<'de>>(self, w: W) -> Result<W::Value, DeErr> {
        w.visit_seq(Seq(Some(EmptyDe), Some(EmptyDe), Some(ListDe(self.auth))))
    }
    any_only!();
}

/// A `T` (which is [`ReqHead`]: asserted by type name) built by serde's own derived code from `v`.
/// The building must succeed (asserted).
fn req_head<'a, T: serde::Deserialize<'a>>(v: HeadDe) -> T {
    assert!(
        core::any::type_name::<T>() == core::any::type_name::<ReqHead>(),
        "the stub's type is the one it stands for"
    );
    match T::deserialize(v) {
        Ok(t) => t,
        Err(_) => panic!("a stub's value is a head"),
    }
}

/// `postcard::from_bytes` in [`frame_len_is_decode_s_header`]. For a [`Frame`]: any answer, a
/// frame or a refusal, whatever the bytes. Every answer of the real decoding is among these as far
/// as `decode` can tell (it passes the frame on without looking at it), so what holds with this
/// holds with postcard. The frame given is `Frame::Cancel` (the proven property does not depend on
/// its value). Any other type: postcard's own body of `from_bytes`, unchanged.
fn from_bytes_spec<'a, T: serde::Deserialize<'a>>(s: &'a [u8]) -> postcard::Result<T> {
    if is::<T, Frame>() {
        if kani::any() {
            return Err(postcard::Error::DeserializeBadEnum);
        }
        let enc = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u8; 4]));
        let n = postcard::to_slice(&Frame::Cancel, enc).unwrap().len();
        return Ok(decoded::<T, Frame>(&enc[..n]));
    }
    let mut de = postcard::Deserializer::from_bytes(s);
    T::deserialize(&mut de)
}

/// `postcard::take_from_bytes` in [`fetch_call_reads_any_cell_bytes`]. For a [`ReqHead`]:
/// [`req_head_rest`]. Any other type: postcard's own body of `take_from_bytes`, unchanged.
fn take_from_bytes_spec<'a, T: serde::Deserialize<'a>>(
    s: &'a [u8],
) -> postcard::Result<(T, &'a [u8])> {
    if is::<T, ReqHead>() {
        let empty = HeadDe { auth: None };
        return req_head_rest(s).map(|rest| (req_head::<T>(empty), rest));
    }
    let mut de = postcard::Deserializer::from_bytes(s);
    let t = T::deserialize(&mut de)?;
    Ok((t, de.finalize()?))
}

/// The broker's frame reader on any input of up to 24 bytes (every frame header, and whole frames
/// with up to 10 bytes of payload): `decode` never panics; it refuses a length prefix exactly as
/// `frame_len` does (so the `Assembler`, which reserves memory from `frame_len` alone, never
/// reserves for a frame `decode` would refuse on its header); a length it takes is
/// 14..=4 + [`MAX_FRAME`]; it asks for more bytes while the frame is not all there, refuses a
/// version it does not speak, and a frame it gives back used exactly its length. (Loop bound:
/// `decode` has no loop; 32 is for the comparison of type names in [`from_bytes_spec`].) The postcard
/// decoding of the payload is any answer (`postcard::from_bytes` stubbed by
/// [`from_bytes_spec`]).
#[kani::proof]
#[kani::unwind(32)]
#[kani::stub(postcard::from_bytes, from_bytes_spec)]
fn frame_len_is_decode_s_header() {
    let (b, n) = bytes::<24>();
    let got = decode(&b[..n]);
    if n < 4 {
        assert!(matches!(got, Err(DecodeError::Short)));
        core::mem::forget(got);
        return;
    }
    match frame_len([b[0], b[1], b[2], b[3]]) {
        Err(e) => assert!(matches!(got, Err(x) if x == e)),
        Ok(total) => {
            assert!(total >= 14 && total <= 4 + MAX_FRAME);
            if n < total {
                assert!(matches!(got, Err(DecodeError::Short)));
            } else if u16::from_le_bytes([b[4], b[5]]) != crate::PROTO_VERSION {
                assert!(matches!(got, Err(DecodeError::Version(_))));
            }
            if let Ok((id, _, used)) = &got {
                assert!(*used == total && *used <= n);
                assert!(
                    *id == u64::from_le_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]])
                );
            }
        }
    }
    // Not dropped: the model checker would unwind the drop code of every variant of `Frame` (it
    // does not see that the stub's frame is `Cancel`) and ran out of 14 GB on it.
    core::mem::forget(got);
}

/// The manager's reader of the start of a cell's `Done` ([`cell::done_head`]), on any bytes the
/// cell wrote (up to 24): no panic; what it returns lies inside the input — the body starts
/// within it, after the head. (Loop bound: a varint is at most 10 bytes, and the head's bytes come
/// after at least 13 bytes of tag, outcome, usage and lengths, so at most 11 of them.)
#[kani::proof]
#[kani::unwind(12)]
fn done_head_reads_any_cell_bytes() {
    let (b, n) = bytes::<24>();
    if let Some(h) = cell::done_head(&b[..n]) {
        assert!(h.body_at <= n);
        assert!(h.head.len() < h.body_at);
    }
}

const OUTCOMES: [Outcome; 8] = [
    Outcome::Ok,
    Outcome::Trap,
    Outcome::CpuLimit,
    Outcome::WallLimit,
    Outcome::Oom,
    Outcome::NoResponse,
    Outcome::Cancelled,
    Outcome::Unavailable,
];

/// Largest head, body and error text of the real `Done` below.
const DONE_HEAD: usize = 2;
const DONE_BODY: usize = 2;
const DONE_ERR: usize = 1;

/// [`cell::done_head`] on the first part of a real `CellOut::Done` with a response: any outcome,
/// every usage figure any value of its type (each varint 1..10 bytes), a head and a body of every
/// length up to 2 with any bytes, an error text absent or of up to 1 byte, any `runtime_init_us`
/// and `heap_bytes`; the first part cut anywhere. Cut before the body: `None` (the head is not all
/// there). Cut at the body or later: the outcome, usage and head of the message, the body's
/// length, and the place where the body lies in the encoding. The encoding is the reference
/// encoder [`crate::kani_ref::encode_done`] (postcard's wire format written out; its test holds
/// it equal to `postcard::to_allocvec`); the reader under proof is the product's, postcard's
/// decoding included, not stubbed.
#[kani::proof]
#[kani::unwind(11)]
fn done_head_finds_the_body_of_a_real_done() {
    let o: u8 = kani::any();
    kani::assume(o < 8);
    let mut usage: [u64; 9] = kani::any();
    usage[5] = usage[5] as u32 as u64; // `hostcalls`
    usage[7] = usage[7] as u32 as u64; // `log_bytes`
    let (hb, hn) = bytes::<DONE_HEAD>();
    let (bb, bn) = bytes::<DONE_BODY>();
    let (eb, en) = bytes::<DONE_ERR>();
    let error = if kani::any() { Some(&eb[..en]) } else { None };
    let d = crate::kani_ref::Done {
        outcome: o,
        usage,
        head: &hb[..hn],
        body: &bb[..bn],
        error,
        runtime_init_us: kani::any(),
        heap_bytes: kani::any(),
    };
    let mut buf = [0u8; 2 + 9 * 10 + 1 + 1 + DONE_HEAD + 1 + DONE_BODY + 2 + DONE_ERR + 20];
    let (len, body_at) = crate::kani_ref::encode_done(&d, &mut buf);
    let cut: usize = kani::any();
    kani::assume(cut <= len);
    match cell::done_head(&buf[..cut]) {
        None => assert!(cut < body_at, "a Done whose head is all there is read"),
        Some(h) => {
            assert!(cut >= body_at, "nothing is read from a head cut short");
            assert!(h.outcome == OUTCOMES[o as usize]);
            let u = Usage {
                cpu_us: usage[0],
                wall_us: usage[1],
                io_wait_us: usage[2],
                instantiate_us: usage[3],
                init_us: usage[4],
                hostcalls: usage[5] as u32,
                mem_peak_bytes: usage[6],
                log_bytes: usage[7] as u32,
                cell_cpu_us: usage[8],
            };
            assert!(h.usage == u);
            same(&h.head, &hb[..hn]);
            assert!(h.body_len == bn && h.body_at == body_at);
            same(&buf[h.body_at..h.body_at + bn], &bb[..bn]);
        }
    }
}

/// The postcard decoding of a [`ReqHead`] at the start of `s` (serde's derived code: two UTF-8
/// strings and a list of up to `MAX_PAIRS` pairs of strings) as [`cell::fetch_call`] sees it: it
/// uses up any number `k` of the bytes of `s` (0..=`s.len()`), then refuses, or gives a head and
/// the rest of `s` after the `k`. The real decoding uses up some of the bytes and refuses, or gives
/// a head and the rest after the bytes it used: among these answers. The head given is the empty
/// one (built in [`take_from_bytes_spec`]): `fetch_call` and `fetch_call_tail` only pass it on,
/// never look into it.
fn req_head_rest(s: &[u8]) -> postcard::Result<&[u8]> {
    let k: usize = kani::any();
    kani::assume(k <= s.len());
    if kani::any() {
        return Err(postcard::Error::DeserializeBadUtf8);
    }
    Ok(&s[k..])
}

/// Longest input [`req_head_taken`] is given (the input of the proofs that use it).
const REQ_TAKE_MAX: usize = 28;

/// A successful postcard decoding of a [`ReqHead`] from `s` as [`request_bearer`] sees it (an
/// over-approximation): it used any number `k` of the bytes (0..=`s.len()`), and it has an
/// `authorization` header whose value is any `vn` ≤ `k` bytes (a real head's strings are made of
/// the bytes it used), followed by spaces up to `REQ_TAKE_MAX` bytes. The spaces change nothing
/// `request_bearer` does: the first thing it does with the value is `trim_ascii`, which drops them
/// with any trailing whitespace of the value itself, and the token it returns lies within the
/// first `vn` bytes. They keep every allocation and copy at a fixed size: with a value of any
/// length CBMC ran out of 14 GB building the formula. A real head without an `authorization`
/// header makes `request_bearer` return `None` at once (nothing after it can fail or give a
/// token). The value may be bytes that are not UTF-8: more than the real one gives;
/// `request_bearer` only compares and copies bytes.
fn req_head_taken<'a, T: serde::Deserialize<'a>>(s: &[u8]) -> T {
    assert!(s.len() <= REQ_TAKE_MAX);
    let k: usize = kani::any();
    kani::assume(k <= s.len());
    let vn: usize = kani::any();
    kani::assume(vn <= k);
    let mut v: [u8; REQ_TAKE_MAX] = kani::any();
    for (i, c) in v.iter_mut().enumerate() {
        if i >= vn {
            *c = b' ';
        }
    }
    let value = unsafe { String::from_utf8_unchecked(v.to_vec()) };
    req_head::<T>(HeadDe { auth: Some(value) })
}

/// The manager's reader of the start of a cell's fetch call ([`cell::fetch_call`]) and of the
/// bytes after its body ([`cell::fetch_call_tail`]), on any bytes the cell wrote (up to 14, and a
/// tail up to [`cell::FETCH_TAIL_MAX`]): no panic; the body starts inside the input, after at least
/// the tag, call id, kind and body length; a core module's JSON head lies before the body; a tail
/// is taken only if it is all used, and one with a timeout only after an `HttpFetch` or
/// `FetchStart` and at least 2 bytes long. The postcard decoding of an HTTP head is
/// [`req_head_rest`] (any length used, any answer: `postcard::take_from_bytes` stubbed by
/// [`take_from_bytes_spec`]); the rest of postcard's decoding (the varints, the core module's head,
/// the timeout) is the real one. The tail reader is checked for every kind of head (what it does
/// depends only on the kind), on its own. (Loop bound: no loop takes more than the 14 input bytes;
/// 21 is for the comparison of type names in [`decoded`].)
#[kani::proof]
#[kani::unwind(21)]
#[kani::stub(postcard::take_from_bytes, take_from_bytes_spec)]
fn fetch_call_reads_any_cell_bytes() {
    let (b, n) = bytes::<14>();
    let got = cell::fetch_call(&b[..n]);
    if let Some(c) = &got {
        assert!(4 <= c.body_at && c.body_at <= n);
        assert!(b[0] == 0, "a host call");
        if let cell::FetchHead::V1(h) = &c.head {
            assert!(h.len() + 4 <= c.body_at);
        }
    }
    // Not dropped: what the harness does with it after the reader is not under proof, and the
    // drop code of a head's list of headers is unwound in full (its length is merged with other
    // paths' and no longer known).
    core::mem::forget(got);
    // the tail reader on its own, for each kind of head
    let (t, tn) = bytes::<{ cell::FETCH_TAIL_MAX }>();
    let head = match kani::any::<u8>() % 3 {
        0 => cell::FetchHead::V1(Vec::new()),
        1 => cell::FetchHead::Http(Default::default()),
        _ => cell::FetchHead::Start(Default::default()),
    };
    match cell::fetch_call_tail(&head, &t[..tn]) {
        Some(Some(_)) => assert!(tn >= 2 && !matches!(head, cell::FetchHead::V1(_))),
        Some(None) => assert!(if matches!(head, cell::FetchHead::V1(_)) {
            tn == 0
        } else {
            tn == 1 && t[0] == 0
        }),
        None => {}
    }
}

/// `postcard::from_bytes` in [`request_bearer_reads_any_typed_head`]: for a [`ReqHead`], the
/// answers of [`req_head_taken`] (never a refusal). Any other type: postcard's own
/// body of `from_bytes`.
fn from_bytes_typed<'a, T: serde::Deserialize<'a>>(s: &'a [u8]) -> postcard::Result<T> {
    if is::<T, ReqHead>() {
        return Ok(req_head_taken::<T>(s));
    }
    let mut de = postcard::Deserializer::from_bytes(s);
    T::deserialize(&mut de)
}

/// `postcard::from_bytes` in [`request_bearer_reads_any_json_head`]: for a [`ReqHead`], a refusal
/// (the head is not postcard, so it is read as the gateway's JSON). Any other type: postcard's own
/// body of `from_bytes`.
fn from_bytes_json<'a, T: serde::Deserialize<'a>>(s: &'a [u8]) -> postcard::Result<T> {
    if is::<T, ReqHead>() {
        return Err(postcard::Error::DeserializeBadUtf8);
    }
    let mut de = postcard::Deserializer::from_bytes(s);
    T::deserialize(&mut de)
}

/// The JSON reader in [`request_bearer_reads_any_typed_head`], where it is never reached (the head
/// decodes as postcard there, so `request_bearer` takes the postcard branch): nothing. Without it
/// the model checker unwinds the real reader on that branch, which it cannot rule out by itself.
/// The real reader is under proof in [`request_bearer_reads_any_json_head`].
fn json_unreached(_head: &[u8], _name: &[u8]) -> Option<Vec<u8>> {
    unreachable!("the head decodes as postcard")
}

/// What [`request_bearer`] promises of a token: not empty, no whitespace at either end, shorter
/// than the head by at least `"Bearer "`.
fn bearer_ok(t: &[u8], n: usize) {
    assert!(!t.is_empty() && t.len() + 7 <= n);
    assert!(!t[0].is_ascii_whitespace() && !t[t.len() - 1].is_ascii_whitespace());
}

/// The bearer token of a request head ([`request_bearer`]) whose postcard decoding as a
/// [`ReqHead`] succeeds (the components' form), on any head of up to 28 bytes: no panic; a token it
/// returns is not empty, has no whitespace at either end, and is shorter than the head by at least
/// `"Bearer "`. The decoding is [`req_head_taken`] (any length used, an `authorization` header
/// with any value no longer than what was used; a head without one gives `None` at once). With
/// [`request_bearer_reads_any_json_head`] (the decoding refuses) this covers every head: the real
/// decoding either refuses or gives a head that is among `req_head_taken`'s answers.
#[kani::proof]
#[kani::unwind(30)]
#[kani::stub(postcard::from_bytes, from_bytes_typed)]
#[kani::stub(crate::json_header_value, json_unreached)]
fn request_bearer_reads_any_typed_head() {
    let (b, n) = bytes::<28>();
    if let Some(t) = request_bearer(&b[..n]) {
        bearer_ok(&t, n);
    }
}

/// [`request_bearer`] on a head whose postcard decoding as a [`ReqHead`] refuses, so that it is
/// read as the gateway's JSON by the real, hand-written reader (`json_header_value`), on any head
/// of up to 28 bytes (the shortest JSON head that carries a token is 26): no panic; a token it
/// returns is as in [`bearer_ok`].
/// `[u8]::eq_ignore_ascii_case` in the JSON reader's proofs: its definition (same length, the
/// same bytes after `to_ascii_lowercase`) written without a loop, for slices of up to 16 bytes
/// (asserted: a longer pair of equal length fails the proof, never passes). Any loop in a function
/// called from the reader's outer loop — core's own body, or an index loop — is flagged by the
/// loop contracts' write-set check (its locals are not in the outer loop's write set), so the
/// comparison is spelled out. The reader compares a token with `authorization` (13 bytes): a
/// token of another length is unequal before any byte is read. Equal to core's on any two slices
/// of up to 16 bytes: [`eq_ignore_ascii_case_stub_is_core`].
fn eq_ignore_ascii_case_stub(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    assert!(a.len() <= 16, "the stub covers slices of up to 16 bytes");
    macro_rules! at {
        ($($k:literal)*) => { $( ($k >= a.len() || a[$k].to_ascii_lowercase() == b[$k].to_ascii_lowercase()) )&&* };
    }
    at!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)
}

/// [`eq_ignore_ascii_case_stub`] is core's `[u8]::eq_ignore_ascii_case`: any two slices of up
/// to 16 bytes (the reader compares tokens with `authorization`, 13), any bytes.
#[kani::proof]
#[kani::unwind(18)]
fn eq_ignore_ascii_case_stub_is_core() {
    let (a, n) = bytes::<16>();
    let (b, m) = bytes::<16>();
    assert!(eq_ignore_ascii_case_stub(&a[..n], &b[..m]) == a[..n].eq_ignore_ascii_case(&b[..m]));
}

/// Heads the JSON reader's proof takes: any bytes, any length up to this.
const JSON_HEAD: usize = 64;
/// Heads [`request_bearer_reads_any_json_head`] takes (the token checks after the reader walk the
/// value byte by byte: with 64 the solver had not finished in 45 min).
const BEARER_HEAD: usize = 28;

/// The gateway's JSON head reader behind [`request_bearer`] (`json_header_value`, the product
/// code with its loop invariants, `#[cfg_attr(kani, kani::loop_invariant(..))]`, checked here:
/// base and step) on any head of up to [`JSON_HEAD`] bytes: no panic, it ends, and a value it
/// returns is shorter than the head. This is the specification [`json_value_shorter`] stands on.
#[kani::proof]
#[kani::unwind(16)]
#[kani::stub(<[u8]>::eq_ignore_ascii_case, eq_ignore_ascii_case_stub)]
fn json_header_value_is_shorter() {
    let (b, n) = bytes::<JSON_HEAD>();
    if let Some(v) = crate::json_header_value(&b[..n], b"authorization") {
        assert!(v.len() < n);
    }
}

/// `json_header_value` in [`request_bearer_reads_any_json_head`]: nothing, or any bytes shorter
/// than the head — every answer of the real reader is among these ([`json_header_value_is_shorter`]).
fn json_value_shorter(head: &[u8], _name: &[u8]) -> Option<Vec<u8>> {
    if !kani::any::<bool>() {
        return None;
    }
    let v: [u8; JSON_HEAD] = kani::any();
    let len: usize = kani::any();
    kani::assume(len < head.len());
    Some(v[..len].to_vec())
}

/// The bearer token of a request head in the gateway's JSON form ([`request_bearer`] when the
/// postcard decoding refuses), on any head of up to [`BEARER_HEAD`] bytes: no panic; a token it
/// returns is not empty, has no whitespace at either end, and is shorter than the head by at least
/// `"Bearer "`. The reader is [`json_value_shorter`] (its specification, proved on the real reader
/// by [`json_header_value_is_shorter`]).
#[kani::proof]
#[kani::unwind(30)]
#[kani::stub(postcard::from_bytes, from_bytes_json)]
#[kani::stub(crate::json_header_value, json_value_shorter)]
fn request_bearer_reads_any_json_head() {
    let (b, n) = bytes::<BEARER_HEAD>();
    if let Some(t) = request_bearer(&b[..n]) {
        bearer_ok(&t, n);
    }
}

/// `a` and `b` are the same bytes: the same length and, at any index, the same byte (one index
/// for all of them at once — cheaper for the model checker than a loop over both).
fn same(a: &[u8], b: &[u8]) {
    assert!(a.len() == b.len());
    let i: usize = kani::any();
    if i < a.len() {
        assert!(a[i] == b[i]);
    }
}

/// The encoders the manager uses for a cell's input without building the enum
/// ([`cell::piece_in`], [`cell::part_in`], [`cell::part_out`]) give exactly the postcard
/// encoding of `CellIn::Piece` / `CellIn::Part` / `CellOut::Part` (so the cell reads the variant
/// the manager meant), and add at most 16 bytes to the data. Any `end`, `total`, `offset`; data of
/// every length up to 4 for `piece_in` and up to 2 for the two `Part` encoders (two varints of up
/// to 5 bytes each did not fit 4 GB with 4), any bytes. (Each length is taken in turn, so every buffer has a size the
/// model checker knows; the reference encoding goes into a fixed buffer, not a growing `Vec`.)
#[kani::proof]
#[kani::unwind(7)]
fn piece_in_is_the_enum() {
    let d: [u8; 4] = kani::any();
    let end: i32 = kani::any();
    for n in 0..=4 {
        let data = &d[..n];
        let piece = cell::piece_in(data, end);
        let mut buf = [0u8; 32];
        same(
            &piece,
            postcard::to_slice(
                &CellIn::Piece {
                    data: data.to_vec(),
                    end,
                },
                &mut buf,
            )
            .unwrap(),
        );
        assert!(piece.len() <= n + 16);
    }
}

/// As [`piece_in_is_the_enum`], for [`cell::part_in`].
#[kani::proof]
#[kani::unwind(7)]
fn part_in_is_the_enum() {
    let d: [u8; 2] = kani::any();
    let (total, offset): (u32, u32) = (kani::any(), kani::any());
    for n in 0..=2 {
        let data = &d[..n];
        let part = cell::part_in(total, offset, data);
        let mut buf = [0u8; 32];
        same(
            &part,
            postcard::to_slice(
                &CellIn::Part {
                    total,
                    offset,
                    data: data.to_vec(),
                },
                &mut buf,
            )
            .unwrap(),
        );
        assert!(part.len() <= n + 16);
    }
}

/// As [`piece_in_is_the_enum`], for [`cell::part_out`].
#[kani::proof]
#[kani::unwind(7)]
fn part_out_is_the_enum() {
    let d: [u8; 2] = kani::any();
    let (total, offset): (u32, u32) = (kani::any(), kani::any());
    for n in 0..=2 {
        let data = &d[..n];
        let out = cell::part_out(total, offset, data);
        let mut buf = [0u8; 32];
        same(
            &out,
            postcard::to_slice(
                &CellOut::Part {
                    total,
                    offset,
                    data: data.to_vec(),
                },
                &mut buf,
            )
            .unwrap(),
        );
        assert!(out.len() <= n + 16);
    }
}

/// A message in parts ([`Assembly`]) under a hostile sender: three parts with any `total` and
/// `offset` (all of `usize`) and data of up to 3 bytes, against any limit up to 8. The buffer is
/// never reserved above the limit; a whole message is exactly `total` bytes, at most the limit,
/// and is the concatenation of the parts that made it, in order; the open message never holds
/// more than its `total`.
#[kani::proof]
#[kani::unwind(10)]
fn assembly_never_takes_more_than_its_limit() {
    let limit: usize = kani::any();
    kani::assume(limit <= 8);
    let mut a = Assembly::new(limit);
    // the spec: the bytes of the message being gathered, as the parts came
    let mut gathered: Vec<u8> = Vec::new();
    for _ in 0..3 {
        let total: usize = kani::any();
        let offset: usize = kani::any();
        let (d, n) = bytes::<3>();
        let data = &d[..n];
        let was_open = a.open();
        let follows = was_open && offset != 0 && total == a.total() && offset == a.got();
        match a.push(total, offset, data) {
            Push::Whole(v) => {
                assert!(v.len() == total && total <= limit && v.capacity() <= limit);
                if offset == 0 {
                    assert!(v[..] == *data);
                } else {
                    assert!(follows);
                    gathered.extend_from_slice(data);
                    assert!(v == gathered);
                }
                gathered.clear();
            }
            Push::More => {
                assert!(a.total() == total && total <= limit && a.got() < total);
                assert!(a.capacity() <= limit);
                if offset == 0 {
                    gathered.clear();
                } else {
                    assert!(follows);
                }
                gathered.extend_from_slice(data);
                assert!(a.got() == gathered.len());
            }
            Push::Dropped | Push::Refused(_) => {
                assert!(!a.open() && a.capacity() == 0);
                gathered.clear();
            }
        }
    }
}

