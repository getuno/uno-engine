// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the manager reads of a cell's, the edge's and the guardian's bytes without touching a ring
//! or a cell: the error a cell gets, JSON and percent escaping, the status of an app's answer head,
//! the log's line cuts, and the KV meter of a request (GAPS D1). Kept apart from `lib.rs` so that
//! the host's fuzz targets (fuzz/mgr) build this file itself.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use spark_proto::cell::CellIn;
use spark_proto::HostCall;

/// `CellIn::Result { Err(code) }` for the cell, encoded as the broker would.
pub(crate) fn result_err(code: spark_proto::ErrCode) -> Vec<u8> {
    postcard::to_allocvec(&CellIn::Result { result: Err(code) }).unwrap_or_default()
}

/// Percent-encoding of a path segment as the gateway's `space_http::enc`.
pub(crate) fn push_enc(o: &mut alloc::string::String, s: &str) {
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            o.push(b as char);
        } else {
            o.push_str(&alloc::format!("%{b:02X}"));
        }
    }
}

/// A JSON string's body: quotes, backslashes and controls escaped.
pub(crate) fn push_json(o: &mut alloc::string::String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&alloc::format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
}

/// The status in an app's answer head, for the log: a component's postcard `RespHead`, a core
/// module's JSON `{"status": N}` (200 without one, as the entry answers). The entry itself checks
/// the head strictly; a head it refuses (502) still reads here as what the app said.
pub(crate) fn answer_status(head: &[u8], component: bool) -> u16 {
    if component {
        return spark_proto::head_from_bytes::<spark_proto::RespHead>(head).map_or(0, |h| h.status);
    }
    let key = b"\"status\"";
    let Some(i) = head.windows(key.len()).position(|w| w == key) else { return 200 };
    let rest = head[i + key.len()..].iter().skip_while(|b| matches!(b, b' ' | b':' | b'\t'));
    let n = rest.take_while(|b| b.is_ascii_digit()).take(3).fold(0u16, |n, b| n * 10 + (b - b'0') as u16);
    if (100..=599).contains(&n) { n } else { 200 }
}

/// An app's line for the log: UTF-8 (lossy), at most `EDGE_LOG_LINE_MAX` bytes.
pub(crate) fn log_text(b: &[u8]) -> alloc::string::String {
    log_cut(alloc::string::String::from_utf8_lossy(b).into_owned())
}

pub(crate) fn log_cut(mut s: alloc::string::String) -> alloc::string::String {
    if s.len() > spark_proto::EDGE_LOG_LINE_MAX {
        let mut end = spark_proto::EDGE_LOG_LINE_MAX;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// The path and query of a request's URL (`https://app.domain/p?q` → `/p?q`), as the gateway's own
/// log line shows them.
pub(crate) fn path_of(url: alloc::string::String) -> alloc::string::String {
    match url.find("://").map(|i| i + 3) {
        Some(i) => match url[i..].find('/') {
            Some(j) => url[i + j..].into(),
            None => "/".into(),
        },
        None => url,
    }
}


/// The entry's counters of `deploy`. At most `MAX_PAIRS` deploys are kept (what one
/// `EdgeUsageReply` carries): past that, the lowest deploy number goes — the gateway numbers new
/// deploys upwards, and has read the old one's counts long before.
pub(crate) fn use_of(m: &mut BTreeMap<u64, spark_proto::EdgeUse>, deploy: u64) -> &mut spark_proto::EdgeUse {
    if !m.contains_key(&deploy) && m.len() >= spark_proto::MAX_PAIRS {
        m.pop_first();
    }
    m.entry(deploy).or_insert_with(|| spark_proto::EdgeUse { deploy, ..Default::default() })
}

/// An account's KV at the entry as the gateway granted it (`K_EDGE_KV`, GAPS D1): the plan's sizes,
/// operations a request, and what is left of the gateway's lease of its monthly quota.
pub(crate) struct KvGrant {
    pub(crate) bytes: u64,
    pub(crate) value_max: u64,
    pub(crate) ops_per_call: u64,
    pub(crate) reads: u64,
    pub(crate) writes: u64,
}

pub(crate) fn kv_use_of(m: &mut BTreeMap<u64, spark_proto::EdgeKvUse>, deploy: u64) -> &mut spark_proto::EdgeKvUse {
    if !m.contains_key(&deploy) && m.len() >= spark_proto::MAX_PAIRS {
        m.pop_first();
    }
    m.entry(deploy).or_insert_with(|| spark_proto::EdgeKvUse { deploy, ..Default::default() })
}

/// A cell's `Kv*` host call as the gateway's meter counts it: (reads, writes).
pub(crate) fn kv_call_ops(call: &HostCall) -> Option<(u64, u64)> {
    match call {
        HostCall::KvGet { .. } | HostCall::KvList { .. } => Some((1, 0)),
        HostCall::KvPut { .. } | HostCall::KvDelete { .. } | HostCall::KvIncr { .. } => Some((0, 1)),
        _ => None,
    }
}

/// A request to `kv.uno.invalid` as the gateway counts it (spark-gw `exec.rs` `kv_batch_answer`):
/// `getWithVersion` one read, a batch a read for each check and a write for each other operation.
/// A body that does not parse counts nothing (the guardian refuses it, as the gateway does first).
/// Counted as it is read ([`json::kv_batch_counts`]): exact for any body, nothing of it built.
pub(crate) fn kv_batch_ops(path: &str, body: &[u8]) -> (u64, u64) {
    let path = path.split('?').next().unwrap_or("");
    if path == "/v1/get" {
        return (1, 0);
    }
    let (reads, n) = json::kv_batch_counts(body).unwrap_or((0, 0));
    (reads, n - reads)
}

/// The plan's KV limits for `reads` + `writes` operations of a request of `deploy` (account
/// `tenant`), `in_call` its operations so far: `Ok(Some((bytes, value_max)))` — go on with these
/// sizes (the lease is taken); `Ok(None)` — the gateway sent no `EdgeKv` for the account (an older
/// gateway): the node's defaults, nothing taken; `Err(())` — refused (`Limit`), as the gateway's
/// `check_limits`: more operations in one request than the plan has, or the month's lease used up.
/// Counted either way, for [`Frame::EdgeKvUsageReply`].
pub(crate) fn kv_gate(grants: &mut BTreeMap<u64, KvGrant>, used: &mut BTreeMap<u64, spark_proto::EdgeKvUse>, deploy: u64, tenant: u64, reads: u64, writes: u64, in_call: &mut u64) -> Result<Option<(u64, u64)>, ()> {
    let u = kv_use_of(used, deploy);
    let Some(g) = grants.get_mut(&tenant) else {
        u.reads += reads;
        u.writes += writes;
        return Ok(None);
    };
    *in_call += reads + writes;
    if *in_call > g.ops_per_call || g.reads < reads || g.writes < writes {
        u.refused += reads + writes;
        return Err(());
    }
    g.reads -= reads;
    g.writes -= writes;
    u.reads += reads;
    u.writes += writes;
    Ok(Some((g.bytes, g.value_max)))
}

/// The plan's KV sizes as the guardian reads them (`uno_guardian_link::kv::limits`).
pub(crate) fn push_kv_limits(head: &mut alloc::string::String, lim: Option<(u64, u64)>) {
    if let Some((bytes, value_max)) = lim {
        head.push_str(&alloc::format!(",[\"x-uno-kv-bytes\",\"{bytes}\"],[\"x-uno-kv-value-max\",\"{value_max}\"]"));
    }
}

/// JSON a cell sent, read without building it (results/node-fuzz-z1-20261110.md, finding M1). A
/// `serde_json::Value` of `[{"":0},{"":0},…]` takes about 95 times the text's bytes (a map's node
/// for every object), so one request of 1 MiB would want three times the manager's 32 MiB heap,
/// and a manager out of memory stops the node. The readers here go through the same parser
/// (`deserialize_any`, so the same text is refused for the same reasons, the same nesting limit)
/// and keep only what is asked for; [`json_fits`] bounds what a `Value` of a text may cost where
/// one is still built.
pub(crate) mod json {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::fmt;
    use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

    /// What [`json_cost`] lets a `Value` cost at most: the manager's heap is 32 MiB.
    pub(crate) const JSON_HEAP_MAX: usize = 4 << 20;

    /// An upper bound of the heap a `serde_json::Value` of `b` takes at its worst, read without
    /// allocating (`spark_proto::json`: the guardian PD bounds its own with the same).
    pub(crate) fn json_cost(b: &[u8]) -> usize {
        spark_proto::json::json_cost_for(b, core::mem::size_of::<serde_json::Value>())
    }

    /// A `Value` of `b` stays within [`JSON_HEAP_MAX`].
    pub(crate) fn json_fits(b: &[u8]) -> bool {
        json_cost(b) <= JSON_HEAP_MAX
    }

    /// Any value, read and dropped.
    pub(crate) struct Skip;
    impl<'de> Deserialize<'de> for Skip {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(Any(|_: Option<&str>| ())).map(|_| Skip)
        }
    }

    /// A visitor that takes every kind of value: a string goes to `f` (`Some`), anything else
    /// gives `f(None)`, its insides read and dropped.
    struct Any<F>(F);
    impl<'de, T, F: FnOnce(Option<&str>) -> T> Visitor<'de> for Any<F> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<T, E> {
            Ok((self.0)(None))
        }
        fn visit_i64<E>(self, _: i64) -> Result<T, E> {
            Ok((self.0)(None))
        }
        fn visit_u64<E>(self, _: u64) -> Result<T, E> {
            Ok((self.0)(None))
        }
        fn visit_f64<E>(self, _: f64) -> Result<T, E> {
            Ok((self.0)(None))
        }
        fn visit_str<E>(self, s: &str) -> Result<T, E> {
            Ok((self.0)(Some(s)))
        }
        fn visit_unit<E>(self) -> Result<T, E> {
            Ok((self.0)(None))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<T, A::Error> {
            while a.next_element::<Skip>()?.is_some() {}
            Ok((self.0)(None))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<T, A::Error> {
            while a.next_key::<Skip>()?.is_some() {
                a.next_value::<Skip>()?;
            }
            Ok((self.0)(None))
        }
    }

    /// A string value (owned), or `None` for any other value.
    struct Str(Option<String>);
    impl<'de> Deserialize<'de> for Str {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(Any(|s: Option<&str>| Str(s.map(String::from))))
        }
    }

    /// A map key, as one of the names asked for.
    struct Key(usize);
    struct KeyV(&'static [&'static str]);
    impl<'de> Visitor<'de> for KeyV {
        type Value = Key;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a key")
        }
        fn visit_str<E>(self, s: &str) -> Result<Key, E> {
            Ok(Key(self.0.iter().position(|k| *k == s).unwrap_or(usize::MAX)))
        }
    }
    fn key<'de, A: MapAccess<'de>>(a: &mut A, names: &'static [&'static str]) -> Result<Option<usize>, A::Error> {
        struct Seed(&'static [&'static str]);
        impl<'de> serde::de::DeserializeSeed<'de> for Seed {
            type Value = Key;
            fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Key, D::Error> {
                d.deserialize_any(KeyV(self.0))
            }
        }
        Ok(a.next_key_seed(Seed(names))?.map(|k| k.0))
    }

    // The visitor methods of the values a reader does not want: `$v` for each, the insides of an
    // array or an object read and dropped.
    macro_rules! scalars {
        ($t:ty, $v:expr) => {
            type Value = $t;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, _: bool) -> Result<$t, E> {
                Ok($v)
            }
            fn visit_i64<E>(self, _: i64) -> Result<$t, E> {
                Ok($v)
            }
            fn visit_u64<E>(self, _: u64) -> Result<$t, E> {
                Ok($v)
            }
            fn visit_f64<E>(self, _: f64) -> Result<$t, E> {
                Ok($v)
            }
        };
    }
    macro_rules! str_unit {
        ($t:ty, $v:expr) => {
            fn visit_str<E>(self, _: &str) -> Result<$t, E> {
                Ok($v)
            }
            fn visit_unit<E>(self) -> Result<$t, E> {
                Ok($v)
            }
        };
    }
    macro_rules! seq_skip {
        ($t:ty, $v:expr) => {
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$t, A::Error> {
                while a.next_element::<Skip>()?.is_some() {}
                Ok($v)
            }
        };
    }
    macro_rules! map_skip {
        ($t:ty, $v:expr) => {
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<$t, A::Error> {
                while a.next_key::<Skip>()?.is_some() {
                    a.next_value::<Skip>()?;
                }
                Ok($v)
            }
        };
    }

    // ------------------------------------------------ env.KV.batch: {"ops": [{"op": …}, …]}
    /// `(checks, operations)` of a KV batch body: the operations of its `ops` array (the last
    /// `ops` key, as a `Value` keeps it), the checks those whose `op` (the last one) is "check";
    /// `None` — no array there, or not JSON.
    pub(crate) fn kv_batch_counts(body: &[u8]) -> Option<(u64, u64)> {
        serde_json::from_slice::<Batch>(body).ok().and_then(|b| b.0)
    }

    struct Batch(Option<(u64, u64)>);
    impl<'de> Deserialize<'de> for Batch {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(BatchV)
        }
    }
    struct BatchV;
    impl<'de> Visitor<'de> for BatchV {
        scalars!(Batch, Batch(None));
        str_unit!(Batch, Batch(None));
        seq_skip!(Batch, Batch(None));
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Batch, A::Error> {
            let mut ops = None;
            while let Some(k) = key(&mut a, &["ops"])? {
                if k == 0 {
                    ops = a.next_value::<Ops>()?.0;
                } else {
                    a.next_value::<Skip>()?;
                }
            }
            Ok(Batch(ops))
        }
    }
    struct Ops(Option<(u64, u64)>);
    impl<'de> Deserialize<'de> for Ops {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(OpsV)
        }
    }
    struct OpsV;
    impl<'de> Visitor<'de> for OpsV {
        scalars!(Ops, Ops(None));
        str_unit!(Ops, Ops(None));
        map_skip!(Ops, Ops(None));
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Ops, A::Error> {
            let (mut checks, mut n) = (0u64, 0u64);
            while let Some(op) = a.next_element::<Op>()? {
                checks += op.0 as u64;
                n += 1;
            }
            Ok(Ops(Some((checks, n))))
        }
    }
    /// One operation: is it a check.
    struct Op(bool);
    impl<'de> Deserialize<'de> for Op {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(OpV)
        }
    }
    struct OpV;
    impl<'de> Visitor<'de> for OpV {
        scalars!(Op, Op(false));
        str_unit!(Op, Op(false));
        seq_skip!(Op, Op(false));
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Op, A::Error> {
            let mut check = false;
            while let Some(k) = key(&mut a, &["op"])? {
                if k == 0 {
                    check = a.next_value::<Str>()?.0.as_deref() == Some("check");
                } else {
                    a.next_value::<Skip>()?;
                }
            }
            Ok(Op(check))
        }
    }

    // ------------------------------------------------ a core module's fetch head
    /// The `method`, `url` and `headers` of a core module's `Fetch` head (`{"method"?, "url",
    /// "headers"?: [[name, value], …]}`), each the last of its key, as a `Value` keeps them; `None`
    /// — not a JSON object.
    #[derive(Default)]
    pub(crate) struct Head {
        /// absent: `None`; a string: `Some(Some)`; any other value (null too): `Some(None)`
        pub(crate) method: Option<Option<String>>,
        pub(crate) method_null: bool,
        pub(crate) url: Option<Option<String>>,
        /// absent or null: `None`; `Some(Ok)`: an array of at most `spark_proto::MAX_PAIRS` pairs of
        /// strings; `Some(Err)`: anything else
        pub(crate) headers: Option<Result<Vec<(String, String)>, ()>>,
    }

    pub(crate) fn fetch_head(b: &[u8]) -> Option<Head> {
        serde_json::from_slice::<HeadDe>(b).ok().and_then(|h| h.0)
    }

    struct HeadDe(Option<Head>);
    impl<'de> Deserialize<'de> for HeadDe {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(HeadV)
        }
    }
    struct HeadV;
    impl<'de> Visitor<'de> for HeadV {
        scalars!(HeadDe, HeadDe(None));
        str_unit!(HeadDe, HeadDe(None));
        seq_skip!(HeadDe, HeadDe(None));
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<HeadDe, A::Error> {
            let mut h = Head::default();
            while let Some(k) = key(&mut a, &["method", "url", "headers"])? {
                match k {
                    0 => {
                        let v = a.next_value::<Nullable>()?;
                        h.method_null = v.0;
                        h.method = Some(v.1);
                    }
                    1 => h.url = Some(a.next_value::<Str>()?.0),
                    2 => h.headers = a.next_value::<Headers>()?.0,
                    _ => {
                        a.next_value::<Skip>()?;
                    }
                }
            }
            Ok(HeadDe(Some(h)))
        }
    }
    /// (null, the string).
    struct Nullable(bool, Option<String>);
    impl<'de> Deserialize<'de> for Nullable {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct W;
            impl<'de> Visitor<'de> for W {
                type Value = Nullable;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("a JSON value")
                }
                fn visit_str<E>(self, s: &str) -> Result<Nullable, E> {
                    Ok(Nullable(false, Some(s.into())))
                }
                fn visit_unit<E>(self) -> Result<Nullable, E> {
                    Ok(Nullable(true, None))
                }
                fn visit_bool<E>(self, _: bool) -> Result<Nullable, E> {
                    Ok(Nullable(false, None))
                }
                fn visit_i64<E>(self, _: i64) -> Result<Nullable, E> {
                    Ok(Nullable(false, None))
                }
                fn visit_u64<E>(self, _: u64) -> Result<Nullable, E> {
                    Ok(Nullable(false, None))
                }
                fn visit_f64<E>(self, _: f64) -> Result<Nullable, E> {
                    Ok(Nullable(false, None))
                }
                seq_skip!(Nullable, Nullable(false, None));
                map_skip!(Nullable, Nullable(false, None));
            }
            d.deserialize_any(W)
        }
    }
    struct Headers(Option<Result<Vec<(String, String)>, ()>>);
    impl<'de> Deserialize<'de> for Headers {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(HeadersV)
        }
    }
    struct HeadersV;
    impl<'de> Visitor<'de> for HeadersV {
        scalars!(Headers, Headers(Some(Err(()))));
        map_skip!(Headers, Headers(Some(Err(()))));
        fn visit_str<E>(self, _: &str) -> Result<Headers, E> {
            Ok(Headers(Some(Err(()))))
        }
        fn visit_unit<E>(self) -> Result<Headers, E> {
            Ok(Headers(None))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Headers, A::Error> {
            let mut out = Ok(Vec::new());
            let mut n = 0usize;
            loop {
                if let Ok(v) = &mut out {
                    let Some(p) = a.next_element::<Pair>()? else { break };
                    n += 1;
                    match p.0 {
                        Some(p) if n <= spark_proto::MAX_PAIRS => v.push(p),
                        _ => out = Err(()),
                    }
                } else if a.next_element::<Skip>()?.is_none() {
                    break;
                }
            }
            Ok(Headers(Some(out)))
        }
    }
    /// `[name, value]`, both strings, nothing more.
    struct Pair(Option<(String, String)>);
    impl<'de> Deserialize<'de> for Pair {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(PairV)
        }
    }
    struct PairV;
    impl<'de> Visitor<'de> for PairV {
        scalars!(Pair, Pair(None));
        str_unit!(Pair, Pair(None));
        map_skip!(Pair, Pair(None));
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Pair, A::Error> {
            let k = a.next_element::<Str>()?;
            let v = if k.is_some() { a.next_element::<Str>()? } else { None };
            let more = v.is_some() && a.next_element::<Skip>()?.is_some();
            while a.next_element::<Skip>()?.is_some() {}
            Ok(Pair(match (k, v, more) {
                (Some(Str(Some(k))), Some(Str(Some(v))), false) => Some((k, v)),
                _ => None,
            }))
        }
    }
}
