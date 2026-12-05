// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! TESTS ONLY: one behaviour suite for every [`Kv`] — `MemKv`, spark-serve's `SnapKv`, and
//! `HttpKv` against the mock service — so that an app sees the same KV whichever is behind it.
//! Panics on the first difference.
//!
//! Versions are compared by order only (`>`), never by value: the service gives them from one
//! sequence, so the first write of a key is not version 1.
//!
//! `q`: the quota the gateway passes; the store behind must enforce the same (`MemKv` takes it from
//! `q`, the mock service from its own settings). `q.bytes` must hold ~40 keys of 90 bytes plus the
//! suite's other keys (4000 is enough); `q.value_max` is 100.

use crate::backends::{Kv, KvQuota};
use spark_proto::ErrCode;
use std::time::{SystemTime, UNIX_EPOCH};

pub const NS: &str = "default";

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn expiry(kv: &dyn Kv, a: u64, key: &str) -> Option<u64> {
    let (keys, _) = kv.list(a, NS, key, None, 10).unwrap();
    keys.into_iter().find(|k| k.key == key).unwrap_or_else(|| panic!("{key} is not listed")).expires_at
}

/// `a`, `b`: two accounts with nothing stored yet.
pub fn run(kv: &dyn Kv, a: u64, b: u64, q: &KvQuota) {
    assert_eq!(q.value_max, 100, "the suite is written for value_max = 100");

    // --- versions and compare-and-swap
    let v1 = kv.put(a, NS, "v", b"1", None, None, q).unwrap();
    assert!(v1 > 0);
    assert_eq!(kv.get(a, NS, "v").unwrap(), Some((b"1".to_vec(), v1)));
    let v2 = kv.put(a, NS, "v", b"2", None, None, q).unwrap();
    assert!(v2 > v1, "versions grow: {v1} then {v2}");
    assert_eq!(kv.put(a, NS, "v", b"x", None, Some(v1), q), Err(ErrCode::Conflict), "a stale version");
    let v3 = kv.put(a, NS, "v", b"3", None, Some(v2), q).unwrap();
    assert!(v3 > v2);
    assert_eq!(kv.get(a, NS, "v").unwrap(), Some((b"3".to_vec(), v3)));
    assert_eq!(kv.put(a, NS, "v", b"x", None, Some(0), q), Err(ErrCode::Conflict), "if_version 0: only if absent");
    assert!(kv.put(a, NS, "fresh", b"x", None, Some(0), q).is_ok(), "if_version 0 on an absent key");

    // --- delete: idempotent; a version is never given twice, not even after a delete
    kv.delete(a, NS, "v").unwrap();
    assert_eq!(kv.get(a, NS, "v").unwrap(), None);
    kv.delete(a, NS, "v").unwrap();
    assert_eq!(kv.put(a, NS, "v", b"x", None, Some(v3), q), Err(ErrCode::Conflict), "the version from before the delete is gone");
    let v4 = kv.put(a, NS, "v", b"4", None, None, q).unwrap();
    assert!(v4 > v3, "after a delete the key gets a new, larger version ({v3} then {v4}), not 1 again");

    // --- accounts are separate
    assert_eq!(kv.get(b, NS, "v").unwrap(), None, "account b does not see a's key");
    kv.put(b, NS, "v", b"bee", None, None, q).unwrap();
    assert_eq!(kv.get(a, NS, "v").unwrap().map(|x| x.0), Some(b"4".to_vec()));
    assert_eq!(kv.list(b, NS, "", None, 100).unwrap().0.len(), 1);

    // --- binary values, keys with characters that mean something in a URL
    let bin: Vec<u8> = (0..=99u8).map(|i| i.wrapping_mul(37) ^ 0x80).chain([0, 255, b'\r', b'\n']).take(100).collect();
    let long = "k".repeat(crate::backends::KV_KEY_MAX);
    let keys = ["a/b", "a?b", "a#b", "a%2Fb", "a%", "a b", "a+b", "a&b=c", "a/incr", "a\\b", "clé", "...", "a..", long.as_str()];
    for k in keys {
        kv.put(a, NS, k, &bin, None, None, q).unwrap_or_else(|e| panic!("put {k:?}: {e:?}"));
    }
    for k in keys {
        assert_eq!(kv.get(a, NS, k).unwrap().map(|x| x.0).as_deref(), Some(&bin[..]), "{k:?}");
    }
    let (listed, _) = kv.list(a, NS, "a", None, 100).unwrap();
    let mut want: Vec<&str> = keys.iter().copied().filter(|k| k.starts_with('a')).collect();
    want.sort();
    assert_eq!(listed.iter().map(|k| k.key.as_str()).collect::<Vec<_>>(), want, "each key is itself: «a/b» is not «a%2Fb»");
    for k in keys {
        kv.delete(a, NS, k).unwrap();
    }

    // --- refused before anything is stored
    assert_eq!(kv.put(a, NS, &format!("{long}k"), b"x", None, None, q), Err(ErrCode::BadArg), "key over 512 bytes");
    assert_eq!(kv.put(a, NS, "", b"x", None, None, q), Err(ErrCode::BadArg));
    assert_eq!(kv.get(a, NS, "").err(), Some(ErrCode::BadArg));
    for dots in [".", ".."] {
        assert_eq!(kv.put(a, NS, dots, b"x", None, None, q), Err(ErrCode::BadArg), "{dots:?}: a dot-segment in a URL");
        assert_eq!(kv.get(a, NS, dots).err(), Some(ErrCode::BadArg));
    }
    assert_eq!(kv.put(a, "Bad NS", "k", b"x", None, None, q), Err(ErrCode::BadArg));
    assert_eq!(kv.list(a, "Bad NS", "", None, 10).err(), Some(ErrCode::BadArg));
    assert_eq!(kv.put(a, NS, "t", b"x", Some(59), None, q), Err(ErrCode::BadArg), "TTL from 60 s");
    assert_eq!(kv.put(a, NS, "big", &[7; 101], None, None, q), Err(ErrCode::TooLarge));
    assert!(kv.put(a, NS, "big", &[7; 100], None, None, q).is_ok(), "exactly the maximum fits");
    kv.delete(a, NS, "big").unwrap();

    // --- TTL
    kv.put(a, NS, "t", b"x", Some(3600), None, q).unwrap();
    let exp = expiry(kv, a, "t").expect("a key with a TTL lists its expiry");
    assert!(exp.abs_diff(now_s() + 3600) <= 5, "expires_at {exp} ≈ now + 3600");
    assert_eq!(expiry(kv, a, "fresh"), None, "no TTL, no expiry");

    // --- counters
    assert_eq!(kv.incr(a, NS, "n", 5, q), Ok(5));
    assert_eq!(kv.incr(a, NS, "n", -7, q), Ok(-2));
    let (val, vn) = kv.get(a, NS, "n").unwrap().unwrap();
    assert_eq!(val, b"-2", "a counter reads as decimal text");
    assert_eq!(kv.incr(a, NS, "n", 0, q), Ok(-2));
    assert!(kv.get(a, NS, "n").unwrap().unwrap().1 > vn, "incr is a write: the version grows");
    kv.put(a, NS, "text", b"abc", None, None, q).unwrap();
    assert_eq!(kv.incr(a, NS, "text", 1, q), Err(ErrCode::BadArg), "not a number");
    kv.put(a, NS, "max", i64::MAX.to_string().as_bytes(), None, None, q).unwrap();
    assert_eq!(kv.incr(a, NS, "max", 1, q), Err(ErrCode::BadArg), "overflow");
    kv.put(a, NS, "hourly", b"10", Some(3600), None, q).unwrap();
    let exp = expiry(kv, a, "hourly").unwrap();
    assert_eq!(kv.incr(a, NS, "hourly", 1, q), Ok(11));
    assert_eq!(expiry(kv, a, "hourly"), Some(exp), "incr keeps the key's TTL");

    // --- list: prefix, pages, cursor
    for i in 0..5 {
        kv.put(a, NS, &format!("p/{i}"), b"x", None, None, q).unwrap();
    }
    kv.put(a, NS, "q/1", b"x", None, None, q).unwrap();
    let (mut got, mut cursor, mut pages) = (Vec::new(), None::<String>, 0);
    loop {
        let (page, next) = kv.list(a, NS, "p/", cursor.as_deref(), 2).unwrap();
        assert!(page.len() <= 2);
        for k in &page {
            assert_eq!(kv.get(a, NS, &k.key).unwrap().map(|x| x.1), Some(k.version), "the listed version is the key's");
        }
        got.extend(page.into_iter().map(|k| k.key));
        pages += 1;
        match next {
            Some(c) => cursor = Some(c),
            None => break,
        }
        assert!(pages < 10, "the cursor does not end");
    }
    assert_eq!(got, ["p/0", "p/1", "p/2", "p/3", "p/4"]);
    assert_eq!(pages, 3);
    assert!(kv.list(b, NS, "p/", None, 10).unwrap().0.is_empty(), "b does not list a's keys");

    // --- a namespace nothing was written to
    assert_eq!(kv.get(a, "other", "k").unwrap(), None);
    assert!(kv.list(a, "other", "", None, 10).unwrap().0.is_empty());
    kv.delete(a, "other", "k").unwrap();
    assert!(kv.put(a, "other", "k", b"x", None, None, q).is_ok(), "the first write makes the namespace");
    assert_eq!(kv.get(a, "other", "k").unwrap().map(|x| x.0), Some(b"x".to_vec()));

    // --- the byte quota: LIMIT, and a delete frees the room
    let mut i = 0;
    let e = loop {
        match kv.put(a, NS, &format!("fill{i}"), &[0; 90], None, None, q) {
            Ok(_) => i += 1,
            Err(e) => break e,
        }
        assert!(i < 1000, "no quota");
    };
    assert_eq!(e, ErrCode::Limit);
    assert!(i > 0);
    assert_eq!(kv.put(b, NS, "fill", &[0; 90], None, None, q).map(|_| ()), Ok(()), "a's quota is not b's");
    kv.delete(a, NS, "fill0").unwrap();
    assert!(kv.put(a, NS, "fill-again", &[0; 90], None, None, q).is_ok(), "a delete frees the room");
}

/// `env.KV.batch` for a [`Kv`] that has it (`MemKv`, `SnapKv`, the node's guardian over the data
/// link — not the KV service): all or nothing. `a`: an account with nothing stored yet.
pub fn run_batch(kv: &dyn Kv, a: u64, q: &KvQuota) {
    use crate::backends::KvOp::{self, Check, Delete, Put};
    let put = |k: &str, v: &str, if_version: Option<u64>| KvOp::Put { key: k.into(), value: v.as_bytes().to_vec(), ttl_s: None, if_version };
    let old = kv.put(a, NS, "b/old", b"o", None, None, q).unwrap();
    let vs = kv.batch(a, NS, &[put("b/state", "s1", Some(0)), Delete { key: "b/old".into(), if_version: Some(old) }, Check { key: "b/none".into(), if_version: 0 }], q).unwrap();
    assert_eq!((vs.len(), vs[1], vs[2]), (3, 0, 0), "{vs:?}");
    assert!(vs[0] > old);
    assert_eq!(kv.get(a, NS, "b/state").unwrap(), Some((b"s1".to_vec(), vs[0])));
    assert_eq!(kv.get(a, NS, "b/old").unwrap(), None);
    // One condition fails: nothing of it is written.
    assert_eq!(kv.batch(a, NS, &[put("b/log", "e", None), put("b/state", "s2", Some(vs[0] + 1000))], q), Err(ErrCode::Conflict));
    assert_eq!(kv.get(a, NS, "b/log").unwrap(), None);
    // Over the quota as a whole: nothing either.
    let over: Vec<KvOp> = (0..60).map(|i| put(&format!("b/f{i}"), &"x".repeat(90), None)).collect();
    assert_eq!(kv.batch(a, NS, &over, q), Err(ErrCode::Limit));
    assert_eq!(kv.get(a, NS, "b/f0").unwrap(), None);
    // Refused before anything is looked at.
    assert_eq!(kv.batch(a, NS, &[put("b/x", "1", None), Delete { key: "b/x".into(), if_version: None }], q), Err(ErrCode::BadArg), "a key twice");
    assert_eq!(kv.batch(a, NS, &[], q), Err(ErrCode::BadArg));
    assert_eq!(kv.batch(a, NS, &[Put { key: "b/t".into(), value: b"x".to_vec(), ttl_s: Some(5), if_version: None }], q), Err(ErrCode::BadArg), "TTL from 60 s");
    assert_eq!(kv.batch(a, NS, &[put("b/big", &"x".repeat(101), None)], q), Err(ErrCode::TooLarge));
    // A namespace nothing was written to yet: the batch makes it, as a put does.
    assert!(kv.batch(a, "batchns", &[put("k", "v", None)], q).is_ok());
    assert_eq!(kv.get(a, "batchns", "k").unwrap().map(|x| x.0), Some(b"v".to_vec()));
}
