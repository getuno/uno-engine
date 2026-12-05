// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests of the history's writer and readers on entries made here (docs/M6.md, "How to check").
//! The copy, a real guardian and the keeper are in `tests/history.rs`.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

const S: &str = "app:ledger";
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// `n` entries from `from`, continuing `prev`; `tag` makes another history of the same positions.
fn chain(from: u64, n: u64, prev: &str, tag: &str) -> Vec<(u64, Vec<u8>, String)> {
    let mut prev = prev.to_string();
    (from..from + n)
        .map(|pos| {
            let e = uno_space::Entry {
                pos,
                prev: prev.clone(),
                id: format!("{tag}-{pos}"),
                by: "u:1".into(),
                op: "put".into(),
                args: json!({"n": pos, "tag": tag}),
                diff: vec![],
                at: 1_700_000_000_000 + pos,
                hash: String::new(),
            }
            .sealed();
            prev = e.hash.clone();
            (pos, e.to_canonical().into_bytes(), e.hash)
        })
        .collect()
}

fn offer(a: &dyn Archive, space: &str, entries: &[(u64, Vec<u8>, String)]) -> Report {
    let mut h = History::new(a);
    for (pos, bytes, _) in entries {
        h.entry(space, *pos, bytes).unwrap();
    }
    h.flush().unwrap();
    h.report
}

fn objects(a: &dyn Archive, space: &str) -> Vec<String> {
    a.list(&format!("{space}/")).unwrap().into_iter().filter(|n| n.ends_with(".uh")).collect()
}

fn all(a: &dyn Archive, space: &str) -> Vec<Vec<u8>> {
    log(a, space, 0, usize::MAX).unwrap().entries
}

#[test]
fn an_object_round_trips_and_any_damage_is_an_error() {
    let es = chain(7, 5, &"ab".repeat(32), "a");
    let o = Object { space: S.into(), line: 2, first: 7, prev: hex32(&"ab".repeat(32)).unwrap(), entries: es.iter().map(|(_, b, h)| (hex32(h).unwrap(), b.clone())).collect() };
    assert_eq!(o.name(), "app:ledger/0002.0000000000000007-0000000000000011.uh");
    let bytes = o.encode();
    assert_eq!(Object::decode(&bytes).unwrap(), o);
    let name = o.name();
    let (space, r) = parse_name(&name).unwrap();
    assert_eq!((space, r.line, r.first, r.last), (S, 2, 7, 11));
    for cut in 0..bytes.len() {
        assert!(Object::decode(&bytes[..cut]).is_err(), "cut at {cut}");
    }
    for i in 0..bytes.len() {
        let mut b = bytes.clone();
        b[i] ^= 0x41;
        assert!(Object::decode(&b).is_err(), "flip at {i}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Object::decode(&longer).is_err());
    // A count that promises more than the bytes hold does not allocate for it.
    let mut body = bytes[..bytes.len() - 4].to_vec();
    let at = 4 + 1 + 1 + 2 + S.len() + 4 + 8;
    body[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let crc = crc32fast::hash(&body);
    body.extend_from_slice(&crc.to_le_bytes());
    assert!(Object::decode(&body).is_err());
}

#[test]
fn names_that_are_not_objects_are_not_parsed() {
    for n in ["x", "app:ledger/", "app:ledger/0000.1-2.uh", "app:ledger/0000.0000000000000002-0000000000000001.uh", "../etc/0000.0000000000000000-0000000000000001.uh", "app:ledger/0000.0000000000000000-0000000000000001.uh.bad", "APP:x/0000.0000000000000000-0000000000000001.uh"] {
        assert!(parse_name(n).is_none(), "{n}");
    }
}

#[test]
fn entries_in_order_become_one_chain_from_genesis() {
    let a = Overlay::empty();
    let es = chain(0, 10_000, ZERO, "a");
    let r = offer(&a, S, &es);
    assert_eq!((r.entries, r.known, r.gaps, r.forks, r.late, r.unreadable), (10_000, 0, 0, 0, 0, 0));
    assert_eq!(objects(&a, S).len(), 3, "4096 + 4096 + 1808");
    assert_eq!(all(&a, S), es.iter().map(|e| e.1.clone()).collect::<Vec<_>>());
    let v = verify(&a, S, None).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["pos"], 9_999);
    assert_eq!(v["hash"], es.last().unwrap().2.as_str());
    assert_eq!((v["entries"].as_u64(), v["base"].as_u64()), (Some(10_000), Some(0)));
    // A page of it.
    let l = log(&a, S, 4_090, 10).unwrap();
    assert_eq!((l.pos, l.base, l.gaps.len()), (Some(9_999), Some(0), 0));
    assert_eq!(l.entries, es[4_090..4_100].iter().map(|e| e.1.clone()).collect::<Vec<_>>());
    let j = log_json(&l);
    assert_eq!((j["entries"][0]["pos"].as_u64(), j["source"].as_str(), j["pos"].as_u64()), (Some(4_090), Some("copy"), Some(9_999)));
}

#[test]
fn folding_again_changes_nothing() {
    let a = Overlay::empty();
    let es = chain(0, 5_000, ZERO, "a");
    offer(&a, S, &es);
    let before: Vec<(String, Vec<u8>)> = objects(&a, S).into_iter().map(|n| (n.clone(), a.get(&n).unwrap().unwrap())).collect();
    // All of it, a part of it, out of order.
    for part in [&es[..], &es[4_000..], &es[100..200], &es[..1]] {
        let r = offer(&a, S, part);
        assert_eq!((r.entries, r.known, r.objects, r.forks, r.gaps), (0, part.len() as u64, 0, 0, 0));
    }
    let after: Vec<(String, Vec<u8>)> = objects(&a, S).into_iter().map(|n| (n.clone(), a.get(&n).unwrap().unwrap())).collect();
    assert_eq!(before, after);
}

#[test]
fn many_small_folds_do_not_leave_an_object_each() {
    let a = Overlay::empty();
    let es = chain(0, 3_000, ZERO, "a");
    for part in es.chunks(10) {
        offer(&a, S, part);
    }
    let names = objects(&a, S);
    assert!(names.len() <= 4, "{names:?}");
    assert_eq!(all(&a, S).len(), 3_000);
    assert_eq!(verify(&a, S, None).unwrap()["ok"], true);
}

#[test]
fn large_entries_seal_by_bytes() {
    let a = Overlay::empty();
    let mut prev = ZERO.to_string();
    let mut es = Vec::new();
    for pos in 0..6u64 {
        let e = uno_space::Entry { pos, prev: prev.clone(), id: format!("b-{pos}"), by: "u".into(), op: "put".into(), args: json!({"v": "x".repeat(1 << 20)}), diff: vec![], at: pos, hash: String::new() }.sealed();
        prev = e.hash.clone();
        es.push((pos, e.to_canonical().into_bytes(), e.hash));
    }
    offer(&a, S, &es);
    let names = objects(&a, S);
    assert_eq!(names.len(), 2, "{names:?}");
    for n in &names {
        assert!(a.get(n).unwrap().unwrap().len() <= SEAL_BYTES + 4096);
    }
    assert_eq!(verify(&a, S, None).unwrap()["ok"], true);
}

#[test]
fn entries_the_keeper_never_got_are_a_gap_and_can_be_filled_later() {
    let a = Overlay::empty();
    let es = chain(0, 30, ZERO, "a");
    offer(&a, S, &es[..10]);
    let r = offer(&a, S, &es[20..]);
    assert_eq!((r.entries, r.gaps, r.forks), (10, 1, 0));
    assert!(r.notes.iter().any(|n| n.contains("GAP: positions 10..19")), "{:?}", r.notes);
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str(), v["pos"].as_u64()), (Some(false), Some("history_gap"), Some(29)), "{v}");
    assert_eq!(v["gaps"], json!([[10, 19]]));
    let l = log(&a, S, 5, 100).unwrap();
    assert_eq!(l.gaps, vec![(10, 19)]);
    assert_eq!(l.entries.len(), 5 + 10);
    // The stale copy that still had them is folded in.
    let r = offer(&a, S, &es);
    assert_eq!((r.entries, r.known, r.gaps, r.forks), (10, 20, 0, 0));
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["entries"].as_u64()), (Some(true), Some(30)), "{v}");
    assert_eq!(all(&a, S), es.iter().map(|e| e.1.clone()).collect::<Vec<_>>());
}

#[test]
fn a_history_that_starts_late_says_so() {
    let a = Overlay::empty();
    let es = chain(0, 30, ZERO, "a");
    let r = offer(&a, S, &es[12..]);
    assert_eq!((r.late, r.gaps), (1, 0));
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str(), v["base"].as_u64()), (Some(false), Some("not_from_genesis"), Some(12)), "{v}");
    let l = log(&a, S, 0, 3).unwrap();
    assert_eq!((l.base, l.entries.len()), (Some(12), 3));
    assert_eq!(verify(&a, "app:other", None).unwrap()["error"], "no_history");
    assert_eq!(log(&a, "app:other", 0, 3).unwrap(), Log::default());
}

#[test]
fn another_history_of_the_same_positions_is_a_fork_and_both_are_kept() {
    let a = Overlay::empty();
    let old = chain(0, 20, ZERO, "a");
    offer(&a, S, &old);
    // The node comes back with other entries from 10 on (it was restored from something older
    // and went on, or it lies).
    let new = chain(10, 15, &old[9].2, "b");
    let r = offer(&a, S, &new);
    assert_eq!((r.entries, r.forks, r.gaps), (15, 1, 0));
    assert!(r.notes.iter().any(|n| n.contains("FORK at position 10")), "{:?}", r.notes);
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str(), v["pos"].as_u64()), (Some(false), Some("history_fork"), Some(24)), "{v}");
    assert_eq!(v["forks"], json!([{"line": 1, "pos": 10}]));
    assert_eq!(v["hash"], new.last().unwrap().2.as_str());
    // The log is the old line up to the fork and the new one from it; the old line's entries
    // are still in the archive.
    let want: Vec<Vec<u8>> = old[..10].iter().chain(new.iter()).map(|e| e.1.clone()).collect();
    assert_eq!(all(&a, S), want);
    let names = objects(&a, S);
    assert!(names.iter().any(|n| n.contains("/0000.")) && names.iter().any(|n| n.contains("/0001.")), "{names:?}");
    let line0 = read_object(&a, names.iter().find(|n| n.contains("/0000.")).unwrap()).unwrap();
    assert_eq!(line0.entries.len(), 20);
    // Folding either copy again does not fork again.
    for again in [&old[..], &new[..], &old[15..]] {
        let r = offer(&a, S, again);
        assert_eq!((r.entries, r.forks, r.known), (0, 0, again.len() as u64), "{:?}", r.notes);
    }
    // The new line goes on.
    let more = chain(25, 5, &new.last().unwrap().2, "b");
    let r = offer(&a, S, &more);
    assert_eq!((r.entries, r.forks), (5, 0));
    assert_eq!(verify(&a, S, None).unwrap()["pos"], 29);
}

#[test]
fn an_entry_that_does_not_continue_the_one_before_is_a_fork_too() {
    let a = Overlay::empty();
    let old = chain(0, 10, ZERO, "a");
    offer(&a, S, &old);
    let other = chain(10, 3, &"11".repeat(32), "b");
    let r = offer(&a, S, &other);
    assert_eq!((r.entries, r.forks), (3, 1));
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str()), (Some(false), Some("history_fork")), "{v}");
    assert_eq!(all(&a, S).len(), 13);
}

#[test]
fn what_is_not_an_entry_with_its_own_hash_is_left_out() {
    let a = Overlay::empty();
    let es = chain(0, 6, ZERO, "a");
    let mut h = History::new(&a);
    h.entry(S, 0, &es[0].1).unwrap();
    h.entry(S, 1, b"not json").unwrap();
    // The right entry under another position's key.
    h.entry(S, 1, &es[2].1).unwrap();
    // An entry changed after it was hashed.
    let tampered = String::from_utf8(es[1].1.clone()).unwrap().replace("\"u:1\"", "\"u:2\"");
    h.entry(S, 1, tampered.as_bytes()).unwrap();
    // A space name that is not one.
    h.entry("../x", 0, &es[0].1).unwrap();
    h.entry(S, 1, &es[1].1).unwrap();
    h.flush().unwrap();
    assert_eq!((h.report.entries, h.report.unreadable), (2, 3));
    assert_eq!(all(&a, S), vec![es[0].1.clone(), es[1].1.clone()]);
    assert_eq!(spaces(&a).unwrap(), vec![S.to_string()]);
}

#[test]
fn verify_finds_an_entry_changed_inside_an_object() {
    let a = Overlay::empty();
    let es = chain(0, 8, ZERO, "a");
    offer(&a, S, &es);
    let name = objects(&a, S).remove(0);
    let mut o = read_object(&a, &name).unwrap();
    // A well-formed object (its CRC is right) whose entry 5 is another one.
    let other = chain(5, 1, &es[4].2, "evil");
    o.entries[5] = (hex32(&other[0].2).unwrap(), other[0].1.clone());
    a.put(&name, &o.encode()).unwrap();
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["error"].as_str(), v["at"].as_u64()), (Some(false), Some("chain_broken"), Some(6)), "{v}");
    // Its listed hash is not its content's.
    o.entries[5].1 = es[5].1.clone();
    a.put(&name, &o.encode()).unwrap();
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["error"].as_str(), v["at"].as_u64()), (Some("chain_broken"), Some(5)), "{v}");
}

#[test]
fn verify_compares_with_what_the_node_says() {
    let a = Overlay::empty();
    let es = chain(0, 8, ZERO, "a");
    offer(&a, S, &es);
    let h = |i: usize| hex32(&es[i].2).unwrap();
    let v = verify(&a, S, Some((7, h(7)))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["node"].as_str()), (Some(true), Some("matches")), "{v}");
    let v = verify(&a, S, Some((3, h(4)))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["node"].as_str(), v["error"].as_str()), (Some(false), Some("differs"), Some("node_differs")), "{v}");
    // The node is ahead of the copy: nothing to compare, the chain itself is fine.
    let v = verify(&a, S, Some((9, h(0)))).unwrap();
    assert_eq!((v["ok"].as_bool(), v["node"].as_str()), (Some(true), Some("not held")), "{v}");
}

#[test]
fn an_object_a_larger_one_contains_is_removed_and_a_damaged_one_set_aside() {
    let a = Overlay::empty();
    let es = chain(0, 40, ZERO, "a");
    offer(&a, S, &es[..10]);
    let small = objects(&a, S).remove(0);
    let small_bytes = a.get(&small).unwrap().unwrap();
    offer(&a, S, &es[10..20]);
    // A replace cut short: the small object is still there next to the one that contains it.
    a.put(&small, &small_bytes).unwrap();
    assert_eq!(objects(&a, S).len(), 2);
    assert_eq!(all(&a, S).len(), 20, "readers skip the contained one");
    let r = offer(&a, S, &es[20..30]);
    assert!(r.freed >= small_bytes.len() as u64);
    assert_eq!(objects(&a, S).len(), 1);
    // The object rots on the disk.
    let name = objects(&a, S).remove(0);
    let mut bytes = a.get(&name).unwrap().unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    a.put(&name, &bytes).unwrap();
    assert_eq!(verify(&a, S, None).unwrap()["error"], "chain_broken");
    // The next fold does not stop at it; what the copy still holds comes back.
    let r = offer(&a, S, &es);
    assert_eq!((r.damaged, r.entries), (1, 40), "{:?}", r.notes);
    assert!(a.list(&format!("{S}/")).unwrap().iter().any(|n| n.ends_with(".uh.bad")));
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["entries"].as_u64()), (Some(true), Some(40)), "{v}");
}

/// A view snapshot (format v1) of these keys.
fn view(keys: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut out = b"UNOV\x01".to_vec();
    out.extend_from_slice(&77u64.to_le_bytes());
    out.extend_from_slice(&(keys.len() as u64).to_le_bytes());
    for (k, v) in keys {
        out.extend_from_slice(&(k.len() as u32).to_le_bytes());
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(&5u64.to_le_bytes());
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

fn window_view(spaces: &[(&str, &[(u64, Vec<u8>, String)])]) -> Vec<u8> {
    let mut keys = BTreeMap::new();
    keys.insert("m/spaces".to_string(), b"3".to_vec());
    for (space, es) in spaces {
        keys.insert(format!("s/{space}/base"), b"{}".to_vec());
        keys.insert(format!("s/{space}/head"), b"{}".to_vec());
        keys.insert(format!("s/{space}/r/t/row-1"), b"{\"a\":1}".to_vec());
        // Not entries: a key one level deeper, a position that is not 16 digits.
        keys.insert(format!("s/{space}/r/j/0000000000000000"), b"row".to_vec());
        keys.insert(format!("s/{space}/j/12"), b"x".to_vec());
        for (pos, bytes, _) in es.iter() {
            keys.insert(format!("s/{space}/j/{pos:016}"), bytes.clone());
        }
    }
    view(&keys)
}

#[test]
fn a_snapshot_continues_the_history_where_its_window_meets_it() {
    let a = Overlay::empty();
    let es = chain(0, 30, ZERO, "a");
    let other = chain(0, 4, ZERO, "o");
    offer(&a, S, &es[..12]);
    // The node's window: 5..29 of one space, all of another.
    let snap = window_view(&[(S, &es[5..]), ("kv:other", &other)]);
    let mut h = History::new(&a);
    h.snapshot(&mut &snap[..], snap.len() as u64).unwrap();
    h.flush().unwrap();
    assert_eq!((h.report.entries, h.report.known, h.report.gaps, h.report.forks, h.report.unreadable), (18 + 4, 7, 0, 0, 0), "{:?}", h.report.notes);
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["pos"].as_u64()), (Some(true), Some(29)), "{v}");
    assert_eq!(verify(&a, "kv:other", None).unwrap()["ok"], true);
    // The node's checkpoint blob as it is on its disk (the chain head first) reads the same.
    let b = Overlay::empty();
    let mut blob = b"UREPHEAD".to_vec();
    blob.extend_from_slice(&[9; 32]);
    blob.extend_from_slice(&snap);
    let mut h = History::new(&b);
    h.snapshot(&mut &blob[..], blob.len() as u64).unwrap();
    h.flush().unwrap();
    assert_eq!(h.report.entries, 25 + 4);
    // Only one space of it.
    let c = Overlay::empty();
    let mut h = History::new(&c).only("kv:other");
    h.snapshot(&mut &snap[..], snap.len() as u64).unwrap();
    h.flush().unwrap();
    assert_eq!(spaces(&c).unwrap(), vec!["kv:other".to_string()]);
}

#[test]
fn a_snapshot_past_the_end_is_a_gap_and_a_different_one_a_fork() {
    let a = Overlay::empty();
    let es = chain(0, 40, ZERO, "a");
    offer(&a, S, &es[..10]);
    let snap = window_view(&[(S, &es[25..])]);
    let mut h = History::new(&a);
    h.snapshot(&mut &snap[..], snap.len() as u64).unwrap();
    h.flush().unwrap();
    assert_eq!((h.report.gaps, h.report.forks), (1, 0));
    assert_eq!(verify(&a, S, None).unwrap()["gaps"], json!([[10, 24]]));

    let b = Overlay::empty();
    offer(&b, S, &es[..20]);
    let forked = chain(15, 10, &es[14].2, "b");
    let snap = window_view(&[(S, &forked)]);
    let mut h = History::new(&b);
    h.snapshot(&mut &snap[..], snap.len() as u64).unwrap();
    h.flush().unwrap();
    assert_eq!((h.report.gaps, h.report.forks, h.report.entries), (0, 1, 10));
    assert_eq!(verify(&b, S, None).unwrap()["forks"], json!([{"line": 1, "pos": 15}]));
}

#[test]
fn a_damaged_snapshot_is_an_error_never_a_panic() {
    let es = chain(0, 6, ZERO, "a");
    let snap = window_view(&[(S, &es)]);
    for cut in 0..snap.len() {
        let a = Overlay::empty();
        let mut h = History::new(&a);
        let e = h.snapshot(&mut &snap[..cut], cut as u64).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "cut at {cut}");
    }
    // The length the seed's header promises is longer than the file.
    let a = Overlay::empty();
    assert!(History::new(&a).snapshot(&mut &snap[..], snap.len() as u64 + 9).is_err());
    assert!(History::new(&a).snapshot(&mut &snap[..], snap.len() as u64 - 1).is_err());
    // Bytes changed anywhere: an error or fewer entries, and what is taken still verifies.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..2_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut b = snap.clone();
        let i = (x % b.len() as u64) as usize;
        b[i] ^= (x >> 32) as u8 | 1;
        let a = Overlay::empty();
        let mut h = History::new(&a);
        let _ = h.snapshot(&mut &b[..], b.len() as u64);
        h.flush().unwrap();
        let v = verify(&a, S, None).unwrap();
        assert_ne!(v["error"], "chain_broken", "flip at {i}: {v}");
    }
}

#[test]
fn the_archive_in_a_directory() {
    let dir = std::env::temp_dir().join(format!("uno-history-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let a = DirArchive::new(dir.join("history"));
    assert!(a.list("").unwrap().is_empty(), "no directory yet");
    let es = chain(0, 5_000, ZERO, "a");
    offer(&a, S, &es);
    offer(&a, "kv:app", &es[..3]);
    assert_eq!(spaces(&a).unwrap(), vec![S.to_string(), "kv:app".to_string()]);
    assert_eq!(a.list("app:ledger/").unwrap().len(), 2);
    assert_eq!(a.list("app:ledger/0000.0000000000004096").unwrap().len(), 1);
    assert_eq!(a.list("app").unwrap().len(), 2);
    assert_eq!(a.list("nope:x/").unwrap().len(), 0);
    assert_eq!(verify(&a, S, None).unwrap()["ok"], true);
    assert_eq!(status(&a).unwrap(), vec![(S.to_string(), 2, 0, 4_999, 1), ("kv:app".to_string(), 1, 0, 2, 1)]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let f = dir.join("history").join(S).join("0000.0000000000000000-0000000000004095.uh");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(dir.join("history").join(S)).unwrap().permissions().mode() & 0o777, 0o700);
    }
    // Names that would leave the directory are refused.
    for bad in ["../x", "app:ledger/../../x", "/etc/passwd", "app:ledger/.hidden", "app:ledger/a/b", "x"] {
        assert!(a.put(bad, b"x").is_err(), "{bad}");
        assert!(a.get(bad).is_err(), "{bad}");
    }
    // A file left by a crash in the middle of a put is not an object.
    std::fs::write(dir.join("history").join(S).join(".tmp-1-x"), b"half").unwrap();
    assert_eq!(a.list("app:ledger/").unwrap().len(), 2);
    let name = a.list("kv:app/").unwrap().remove(0);
    a.delete(&name).unwrap();
    a.delete(&name).unwrap();
    assert_eq!(a.get(&name).unwrap(), None);
    // An overlay over it: what is put there is seen, the directory is not touched.
    let ov = Overlay::over(&a);
    offer(&ov, S, &chain(5_000, 10, &es.last().unwrap().2, "a"));
    assert_eq!(verify(&ov, S, None).unwrap()["pos"], 5_009);
    assert_eq!(verify(&a, S, None).unwrap()["pos"], 4_999);
    assert_eq!(a.list("app:ledger/").unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_fold_state_round_trips_and_garbage_is_no_state() {
    let dir = std::env::temp_dir().join(format!("uno-history-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(State::read(&dir), State::default());
    let s = State { seed: 7, folded: 123_456, hash: [0xab; 32] };
    s.write(&dir).unwrap();
    assert_eq!(State::read(&dir), s);
    for garbage in ["", "uno-history-state 2\nseed 1\n", "uno-history-state 1\nfolded x y\n", "uno-history-state 1\nfolded 5 abcd\n", "uno-history-state 1\nwhat 5\n"] {
        std::fs::write(State::path(&dir), garbage).unwrap();
        assert_eq!(State::read(&dir), State::default(), "{garbage:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

struct Meter {
    held: AtomicU64,
    max: u64,
}

impl Budget for Meter {
    fn take(&self, bytes: u64) -> bool {
        self.held.try_update(Ordering::SeqCst, Ordering::SeqCst, |h| (h + bytes <= self.max).then_some(h + bytes)).is_ok()
    }
    fn give(&self, bytes: u64) {
        self.held.fetch_sub(bytes, Ordering::SeqCst);
    }
}

#[test]
fn the_archive_is_counted_against_the_budget() {
    let a = Overlay::empty();
    let m = Meter { held: AtomicU64::new(0), max: 200_000 };
    let es = chain(0, 2_000, ZERO, "a");
    let mut refused = None;
    for part in es.chunks(100) {
        let mut h = History::new(&a).with_budget(Some(&m));
        for (pos, bytes, _) in part {
            h.entry(S, *pos, bytes).unwrap();
        }
        if let Err(e) = h.flush() {
            refused = Some((part[0].0, e));
            break;
        }
        // What is counted is what is there (replaced objects are given back).
        let there: u64 = objects(&a, S).iter().map(|n| a.get(n).unwrap().unwrap().len() as u64).sum();
        assert_eq!(m.held.load(Ordering::SeqCst), there);
    }
    let (at, e) = refused.expect("2000 entries do not fit 200 kB");
    assert_eq!(e.kind(), io::ErrorKind::StorageFull);
    // Nothing was lost on the way: the history ends where the budget did, and verifies.
    let v = verify(&a, S, None).unwrap();
    assert_eq!((v["ok"].as_bool(), v["pos"].as_u64()), (Some(true), Some(at - 1)), "{v}");
}

#[test]
fn a_fold_over_many_spaces_keeps_few_chains_in_memory() {
    let a = Overlay::empty();
    let es = chain(0, 40, ZERO, "a");
    let names: Vec<String> = (0..300).map(|i| format!("app:s{i}")).collect();
    let mut h = History::new(&a);
    for n in &names {
        for (pos, bytes, _) in &es[..30] {
            h.entry(n, *pos, bytes).unwrap();
        }
    }
    h.flush().unwrap();
    // The next fold meets every space again: what it holds of each is read back to join.
    let mut h = History::new(&a);
    for n in &names {
        for (pos, bytes, _) in &es[20..] {
            h.entry(n, *pos, bytes).unwrap();
        }
        assert!(h.spaces.values().map(|s| s.cache.len()).sum::<usize>() <= CACHED_TOTAL);
    }
    h.flush().unwrap();
    assert_eq!((h.report.entries, h.report.known, h.report.forks, h.report.gaps), (300 * 10, 300 * 10, 0, 0));
    for n in [&names[0], &names[150], &names[299]] {
        let v = verify(&a, n, None).unwrap();
        assert_eq!((v["ok"].as_bool(), v["pos"].as_u64()), (Some(true), Some(39)), "{v}");
    }
}
