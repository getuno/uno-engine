// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests of the no_std core (frames, chain, signatures, outbox, acceptor). The transport, the
//! copy file and the Replicator are tested in `tests/` with the `std` feature.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::*;
use crate::chain::Hash;

fn key(n: u8) -> NodeKey {
    NodeKey::from_seed(&[n; 32])
}

#[test]
fn frames_round_trip_and_refuse_damage() {
    let k = key(1);
    let frames = vec![
        Frame::Hello { stream: "fnd-n1".into(), node_pub: k.public() },
        Frame::State { lsn: 7, hash: [9; 32] },
        Frame::Append { lsn: 8, prev: [9; 32], space: "bank:main".into(), batch: b"{\"x\":1}\n".to_vec(), sig: [3; 64] },
        Frame::Append { lsn: 1, prev: GENESIS, space: String::new(), batch: Vec::new(), sig: [0; 64] },
        Frame::Ack { lsn: 8, hash: [1; 32], sig: [2; 64] },
        Frame::Nack { expected: 9, hash: [1; 32], reason: Reason::Gap },
        Frame::Nack { expected: 9, hash: [1; 32], reason: Reason::Seed },
        Frame::Seed { lsn: 40, hash: [7; 32], total: 1 << 30, digest: [8; 32], sig: [4; 64] },
        Frame::SeedData { offset: 65536, data: vec![1, 2, 3] },
        Frame::SeedData { offset: 0, data: Vec::new() },
        Frame::Fetch { stream: "fnd-n1".into(), node_pub: k.public(), from: 12 },
        Frame::Mark { lsn: 40, hash: [7; 32], total: 1 << 30, digest: [8; 32], sig: [4; 64] },
    ];
    for f in &frames {
        let e = f.encode();
        assert_eq!(&Frame::decode(&e).unwrap(), f);
        for cut in 0..e.len() {
            assert!(Frame::decode(&e[..cut]).is_err(), "cut at {cut}");
        }
        let mut long = e.clone();
        long.push(0);
        assert!(Frame::decode(&long).is_err());
    }
    let mut bad = frames[0].encode();
    bad[4] = 2;
    assert!(Frame::decode(&bad).is_err(), "version");
    bad = frames[5].encode();
    *bad.last_mut().unwrap() = 99;
    assert!(Frame::decode(&bad).is_err(), "reason");
    assert!(Frame::decode(&Frame::Hello { stream: "Bad Name".into(), node_pub: [0; 32] }.encode()).is_err());
    assert!(valid_stream("node-1.fnd") && !valid_stream("") && !valid_stream(".x") && !valid_stream(&"a".repeat(65)));
}

#[test]
fn chain_binds_everything() {
    let h1 = batch_hash(&GENESIS, 1, "s", b"a");
    assert_ne!(h1, batch_hash(&GENESIS, 2, "s", b"a"));
    assert_ne!(h1, batch_hash(&GENESIS, 1, "t", b"a"));
    assert_ne!(h1, batch_hash(&GENESIS, 1, "s", b"b"));
    assert_ne!(h1, batch_hash(&[1; 32], 1, "s", b"a"));
    // space/batch boundary is length-prefixed: ("sa", "") ≠ ("s", "a")
    assert_ne!(batch_hash(&GENESIS, 1, "sa", b""), batch_hash(&GENESIS, 1, "s", b"a"));
    let (n, head) = chain::fold([("s", &b"a"[..]), ("s", &b"b"[..])]);
    assert_eq!(n, 2);
    assert_eq!(head, batch_hash(&h1, 2, "s", b"b"));
}

#[test]
fn signatures_are_domain_separated() {
    let k = key(1);
    let h = [5; 32];
    let s = k.sign_append("st", &h);
    assert!(sign::verify_append(&k.public(), "st", &h, &s));
    assert!(!sign::verify_append(&k.public(), "st2", &h, &s), "another stream");
    assert!(!sign::verify_append(&key(2).public(), "st", &h, &s), "another key");
    assert!(!sign::verify_ack(&k.public(), "st", 1, &h, &s), "append sig is not an ack sig");
    let a = k.sign_ack("st", 1, &h);
    assert!(sign::verify_ack(&k.public(), "st", 1, &h, &a));
    assert!(!sign::verify_ack(&k.public(), "st", 2, &h, &a));
    assert_eq!(sign::unhex::<32>(&sign::hex(&k.public())), Some(k.public()));
    assert_eq!(sign::unhex::<2>("abc"), None);
    assert_eq!(sign::unhex::<2>("ab cd\n"), Some([0xab, 0xcd]));
    let d = [6; 32];
    let sd = k.sign_seed("st", 3, &h, 100, &d);
    assert!(sign::verify_seed(&k.public(), "st", 3, &h, 100, &d, &sd));
    assert!(!sign::verify_seed(&k.public(), "st", 3, &h, 101, &d, &sd), "another size");
    assert!(!sign::verify_seed(&k.public(), "st", 3, &h, 100, &[0; 32], &sd), "another digest");
    assert!(!sign::verify_seed(&k.public(), "st", 4, &h, 100, &d, &sd), "another lsn");
    assert!(!sign::verify_append(&k.public(), "st", &h, &sd), "seed sig is not an append sig");
}

/// A seed moves the keeper to the node's checkpoint; the chain continues from there.
/// A MARK (M6b) is of use only about what the keeper holds, and only from the node: it carries
/// the signature a SEED of the same checkpoint would — so the seed record a keeper writes from
/// it verifies as one the node sent.
#[test]
fn acceptor_takes_a_mark_of_what_it_holds_from_the_node() {
    let k = key(1);
    let ac = Acceptor::new("st", k.public(), 12, [12; 32]);
    let d = [9; 32];
    let sig = k.sign_seed("st", 7, &[7; 32], 77, &d);
    assert!(ac.check_mark(7, &[7; 32], 77, &d, &sig));
    assert_eq!(ac.state(), Frame::State { lsn: 12, hash: [12; 32] }, "a mark moves nothing");
    assert!(!ac.check_mark(7, &[7; 32], 78, &d, &sig), "size not signed");
    assert!(!ac.check_mark(7, &[8; 32], 77, &d, &sig), "hash not signed");
    assert!(!ac.check_mark(7, &[7; 32], 77, &d, &key(2).sign_seed("st", 7, &[7; 32], 77, &d)), "another node");
    assert!(!ac.check_mark(7, &[7; 32], 77, &d, &k.sign_seed("other", 7, &[7; 32], 77, &d)), "another stream");
    assert!(ac.check_mark(12, &[12; 32], 77, &d, &k.sign_seed("st", 12, &[12; 32], 77, &d)), "the newest record");
    assert!(!ac.check_mark(13, &[13; 32], 77, &d, &k.sign_seed("st", 13, &[13; 32], 77, &d)), "past the copy");
    assert!(!ac.check_mark(0, &GENESIS, 77, &d, &k.sign_seed("st", 0, &GENESIS, 77, &d)), "nothing to mark");
    // Any keeper before M6b refuses the frame as one it cannot read: hence the capability bit.
    assert_eq!(Frame::Mark { lsn: 7, hash: [7; 32], total: 77, digest: d, sig }.encode()[5], 9);
}

#[test]
fn acceptor_takes_a_seed_only_forward() {
    let k = key(1);
    let mut ac = Acceptor::new("st", k.public(), 5, [5; 32]);
    let d = [9; 32];
    let sig = k.sign_seed("st", 12, &[12; 32], 77, &d);
    assert_eq!(ac.check_seed(12, &[12; 32], 77, &d, &sig), Verdict::Accept { hash: [12; 32] });
    assert_eq!(ac.check_seed(12, &[12; 32], 78, &d, &sig), Verdict::Refuse(Reason::BadSig), "size not signed");
    assert_eq!(ac.check_seed(12, &[12; 32], 77, &d, &key(2).sign_seed("st", 12, &[12; 32], 77, &d)), Verdict::Refuse(Reason::BadSig));
    let back = k.sign_seed("st", 5, &[5; 32], 77, &d);
    assert_eq!(ac.check_seed(5, &[5; 32], 77, &d, &back), Verdict::Refuse(Reason::Seed), "same point");
    let back = k.sign_seed("st", 2, &[2; 32], 77, &d);
    assert_eq!(ac.check_seed(2, &[2; 32], 77, &d, &back), Verdict::Refuse(Reason::Seed), "behind");
    assert!(Reason::Seed.is_final());
    ac.reseed(12, [12; 32]);
    assert_eq!(ac.state(), Frame::State { lsn: 12, hash: [12; 32] });
    // and APPEND 13 chains off the seed's hash
    let h13 = batch_hash(&[12; 32], 13, "s", b"x");
    assert_eq!(ac.check(13, &[12; 32], "s", b"x", &k.sign_append("st", &h13)), Verdict::Accept { hash: h13 });
    assert_eq!(ac.check(13, &[5; 32], "s", b"x", &k.sign_append("st", &batch_hash(&[5; 32], 13, "s", b"x"))), Verdict::Refuse(Reason::Fork));
}

/// The sender and the keeper, wired directly: every verdict and every resume path.
#[test]
fn outbox_and_acceptor_agree() {
    let node = key(1);
    let mut ob = Outbox::new("st", node.clone(), 0, GENESIS, outbox::Window { max_entries: 3, max_bytes: 1 << 20, overflow: Overflow::Wait });
    let mut ac = Acceptor::new("st", node.public(), 0, GENESIS);
    assert_eq!(ob.on_state(0, GENESIS), Ok(Resume::FromWindow));
    assert!(ob.next_to_send().is_none());
    let l1 = ob.push("a", b"1");
    let l2 = ob.push("a", b"2");
    assert_eq!((l1, l2, ob.last(), ob.acked()), (1, 2, 2, 0));
    assert!(ob.has_room(1));
    ob.push("a", b"3");
    assert!(!ob.has_room(1), "window of 3");
    let e1 = ob.next_to_send().unwrap().clone();
    let e2 = ob.next_to_send().unwrap().clone();
    let e3 = ob.next_to_send().unwrap().clone();
    assert!(ob.next_to_send().is_none());

    // In order: accepted; the ACK moves the window.
    let Verdict::Accept { hash } = ac.check(e1.lsn, &e1.prev, &e1.space, &e1.batch, &e1.sig) else { panic!() };
    assert_eq!(hash, e1.hash);
    ac.advance(1, hash);
    assert_eq!(ob.on_ack(1, hash), Ok(()));
    assert_eq!((ob.acked(), ob.pending()), (1, 2));
    assert!(ob.has_room(1));
    // Duplicate (a resend after a break): nothing written, cumulative ACK.
    assert_eq!(ac.check(e1.lsn, &e1.prev, &e1.space, &e1.batch, &e1.sig), Verdict::Duplicate);
    // Out of order: 3 before 2 is a gap.
    assert_eq!(ac.check(e3.lsn, &e3.prev, &e3.space, &e3.batch, &e3.sig), Verdict::Refuse(Reason::Gap));
    // The gap NACK re-syncs the sender from the keeper's position.
    assert_eq!(ob.on_nack(2, ac.head(), Reason::Gap), Ok(Resume::FromWindow));
    assert_eq!(ob.next_to_send().unwrap().lsn, 2);
    // A tampered batch: the signature fails before anything else.
    let mut bad = e2.batch.clone();
    bad[0] ^= 1;
    assert_eq!(ac.check(e2.lsn, &e2.prev, &e2.space, &bad, &e2.sig), Verdict::Refuse(Reason::BadSig));
    // A stranger's signature.
    let s = key(9).sign_append("st", &e2.hash);
    assert_eq!(ac.check(e2.lsn, &e2.prev, &e2.space, &e2.batch, &s), Verdict::Refuse(Reason::BadSig));
    // Same LSN, other history (another node's chain), properly signed by our key: a fork.
    let h = batch_hash(&[7; 32], 2, "a", b"2");
    let s = node.sign_append("st", &h);
    assert_eq!(ac.check(2, &[7; 32], "a", b"2", &s), Verdict::Refuse(Reason::Fork));
    assert_eq!(ob.on_nack(2, [7; 32], Reason::Fork), Err(Fatal::Refused(Reason::Fork)));
    // Then the real thing.
    let Verdict::Accept { hash: h2 } = ac.check(e2.lsn, &e2.prev, &e2.space, &e2.batch, &e2.sig) else { panic!() };
    ac.advance(2, h2);
    let Verdict::Accept { hash: h3 } = ac.check(e3.lsn, &e3.prev, &e3.space, &e3.batch, &e3.sig) else { panic!() };
    ac.advance(3, h3);
    // One cumulative ACK covers both.
    assert_eq!(ob.on_ack(3, h3), Ok(()));
    assert_eq!((ob.acked(), ob.pending(), ob.head()), (3, 0, h3));
    assert_eq!(ob.on_ack(2, h2), Ok(()), "an older ACK is harmless");
    assert_eq!(ob.on_ack(5, h3), Err(Fatal::BadAck { lsn: 5 }));
    assert_eq!(ob.on_ack(3, [0; 32]), Err(Fatal::Fork { lsn: 3 }));

    // Reconnect: STATE equal to ours = nothing to send; behind within the window = resend.
    ob.push("a", b"4");
    ob.push("a", b"5");
    ob.on_disconnect();
    assert!(ob.next_to_send().is_none(), "not before STATE");
    assert_eq!(ob.on_state(3, h3), Ok(Resume::FromWindow));
    assert_eq!(ob.next_to_send().unwrap().lsn, 4);
    assert_eq!(ob.next_to_send().unwrap().lsn, 5);
    // The keeper says it has 4 with the right hash: 4 is acknowledged by that, 5 resent.
    ob.on_disconnect();
    let hash4 = batch_hash(&h3, 4, "a", b"4");
    assert_eq!(ob.on_state(4, hash4), Ok(Resume::FromWindow));
    assert_eq!((ob.acked(), ob.pending()), (4, 1));
    assert_eq!(ob.next_to_send().unwrap().lsn, 5);
    // The keeper is ahead of us: our journal is old — never overwrite, stop.
    ob.on_disconnect();
    assert_eq!(ob.on_state(9, [1; 32]), Err(Fatal::Ahead { keeper: 9, ours: 5 }));
    // The keeper has 4 but with another hash: fork.
    assert_eq!(ob.on_state(4, [1; 32]), Err(Fatal::Fork { lsn: 4 }));
}

/// Drives a catch-up over an in-memory journal the way the Replicator does.
fn run_catchup(ob: &mut Outbox, journal: &[(String, Vec<u8>)], keeper: Lsn, keeper_hash: Hash, ac: Option<&mut Acceptor>) -> Result<Vec<Lsn>, Fatal> {
    let mut c = ob.begin_catchup(keeper, keeper_hash);
    let key = NodeKey::from_seed(&[1; 32]);
    let mut sent = Vec::new();
    let mut ac = ac;
    while let Some(lsn) = c.wanted() {
        let Some((space, batch)) = journal.get(lsn as usize - 1) else { break };
        if let Some(e) = c.step(&key, "st", space, batch)? {
            if let Some(a) = ac.as_deref_mut() {
                let Verdict::Accept { hash } = a.check(e.lsn, &e.prev, &e.space, &e.batch, &e.sig) else { panic!("{}", e.lsn) };
                a.advance(e.lsn, hash);
            }
            ob.on_catchup_sent(e.lsn, e.hash);
            sent.push(e.lsn);
        }
    }
    c.finish()?;
    ob.on_resynced();
    Ok(sent)
}

#[test]
fn catchup_from_the_journal_when_the_keeper_lost_its_disk() {
    let node = key(1);
    let journal: Vec<(String, Vec<u8>)> = (1..=5u8).map(|i| ("s".to_string(), vec![i])).collect();
    let (last, head) = chain::fold(journal.iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    let mut ob = Outbox::new("st", node.clone(), last, head, Default::default());
    ob.push("s", &[6]);
    // Keeper has nothing: full replay, then the window.
    assert_eq!(ob.on_state(0, GENESIS), Ok(Resume::FromJournal { keeper: 0, keeper_hash: GENESIS }));
    assert!(ob.next_to_send().is_none(), "not until the journal part is sent");
    let mut ac = Acceptor::new("st", node.public(), 0, GENESIS);
    assert_eq!(run_catchup(&mut ob, &journal, 0, GENESIS, Some(&mut ac)), Ok(vec![1, 2, 3, 4, 5]));
    assert_eq!(ac.head(), head);
    assert_eq!(ob.next_to_send().unwrap().lsn, 6);
    // ACKs for catch-up batches verify against the remembered hashes; the last one closes the hole.
    assert_eq!(ob.on_ack(3, batch_hash(&batch_hash(&batch_hash(&GENESIS, 1, "s", &[1]), 2, "s", &[2]), 3, "s", &[3])), Ok(()));
    assert_eq!(ob.acked(), 3);
    assert_eq!(ob.on_ack(4, [1; 32]), Err(Fatal::Fork { lsn: 4 }));
    assert_eq!(ob.on_ack(5, head), Ok(()));
    assert_eq!((ob.acked(), ob.hole()), (5, 0));
    // Keeper has 2 of them, right hash.
    ob.on_disconnect();
    let h2 = batch_hash(&batch_hash(&GENESIS, 1, "s", &[1]), 2, "s", &[2]);
    let mut ob = Outbox::new("st", node.clone(), last, head, Default::default());
    assert_eq!(ob.on_state(2, h2), Ok(Resume::FromJournal { keeper: 2, keeper_hash: h2 }));
    assert_eq!(run_catchup(&mut ob, &journal, 2, h2, None), Ok(vec![3, 4, 5]));
    // Keeper has 2 of them, wrong hash: fork, do not overwrite.
    let mut ob = Outbox::new("st", node.clone(), last, head, Default::default());
    assert_eq!(run_catchup(&mut ob, &journal, 2, [1; 32], None), Err(Fatal::Fork { lsn: 2 }));
    // A journal that does not match our own head (edited file): fork at the end.
    let mut edited = journal.clone();
    edited[4].1 = vec![99];
    let mut ob = Outbox::new("st", node.clone(), last, head, Default::default());
    assert_eq!(run_catchup(&mut ob, &edited, 0, GENESIS, None), Err(Fatal::Fork { lsn: 5 }));
    // A journal shorter than the floor.
    let mut ob = Outbox::new("st", node.clone(), last, head, Default::default());
    assert_eq!(run_catchup(&mut ob, &journal[..3], 0, GENESIS, None), Err(Fatal::Fork { lsn: 4 }));
}

/// A catch-up anchored on a point of our own chain reads only what the keeper lacks, and still
/// refuses a keeper whose history differs before sending anything above its position.
#[test]
fn catchup_from_an_anchor_reads_only_the_lag() {
    let node = key(1);
    let journal: Vec<(String, Vec<u8>)> = (1..=8u8).map(|i| ("s".to_string(), vec![i])).collect();
    let hash_at = |n: usize| chain::fold(journal[..n].iter().map(|(s, b)| (s.as_str(), b.as_slice()))).1;
    let (last, head) = (8, hash_at(8));
    let ob = Outbox::new("st", node.clone(), last, head, Default::default());
    let drive = |c: &mut Catchup| -> Result<Vec<Lsn>, Fatal> {
        let mut sent = Vec::new();
        while let Some(lsn) = c.wanted() {
            let (space, batch) = &journal[lsn as usize - 1];
            if let Some(e) = c.step(&node, "st", space, batch)? {
                sent.push(e.lsn);
            }
        }
        c.finish()?;
        Ok(sent)
    };
    // Anchored exactly at the keeper: reads 6..=8 only.
    let mut c = ob.begin_catchup_at(5, hash_at(5), 5, hash_at(5)).unwrap();
    assert_eq!(c.wanted(), Some(6));
    assert_eq!(drive(&mut c), Ok(vec![6, 7, 8]));
    // Anchored below the keeper (the journal's oldest point): the keeper's hash is checked on the way.
    let mut c = ob.begin_catchup_at(5, hash_at(5), 3, hash_at(3)).unwrap();
    assert_eq!(c.wanted(), Some(4));
    assert_eq!(drive(&mut c), Ok(vec![6, 7, 8]));
    let mut c = ob.begin_catchup_at(5, [1; 32], 3, hash_at(3)).unwrap();
    assert_eq!(drive(&mut c), Err(Fatal::Fork { lsn: 5 }), "nothing above 5 sent");
    // The keeper's hash differs at the anchor itself: refused before reading anything.
    assert_eq!(ob.begin_catchup_at(5, [1; 32], 5, hash_at(5)).err(), Some(Fatal::Fork { lsn: 5 }));
    // An anchor above the keeper, or a forged genesis: refused.
    assert!(ob.begin_catchup_at(2, hash_at(2), 3, hash_at(3)).is_err());
    assert!(ob.begin_catchup_at(2, hash_at(2), 0, [1; 32]).is_err());
    // A wrong anchor hash (not our chain) cannot meet the window: fork at the floor.
    let mut c = ob.begin_catchup_at(5, hash_at(5), 3, [2; 32]).unwrap();
    assert!(drive(&mut c).is_err());
}

#[test]
fn detach_drops_the_oldest_into_the_hole_and_refills_from_the_journal() {
    let node = key(1);
    let journal: alloc::rc::Rc<core::cell::RefCell<Vec<(String, Vec<u8>)>>> = Default::default();
    let w = outbox::Window { max_entries: 3, max_bytes: 1 << 20, overflow: Overflow::Detach };
    let mut ob = Outbox::new("st", node.clone(), 0, GENESIS, w);
    let mut ac = Acceptor::new("st", node.public(), 0, GENESIS);
    // The keeper is away: 10 pushes into a window of 3 — never full for the caller.
    for i in 1..=10u8 {
        assert!(ob.has_room(1));
        journal.borrow_mut().push(("s".into(), vec![i]));
        assert_eq!(ob.push("s", &[i]), i as Lsn);
    }
    assert_eq!((ob.acked(), ob.hole(), ob.pending(), ob.last()), (0, 7, 3, 10));
    let (_, head) = chain::fold(journal.borrow().iter().map(|(s, b)| (s.as_str(), b.as_slice())));
    assert_eq!(ob.head(), head);
    // The keeper comes back empty: catch-up 1..=7 from the journal, then 8..=10 from the window.
    assert_eq!(ob.on_state(0, GENESIS), Ok(Resume::FromJournal { keeper: 0, keeper_hash: GENESIS }));
    let j = journal.borrow().clone();
    assert_eq!(run_catchup(&mut ob, &j, 0, GENESIS, Some(&mut ac)), Ok(vec![1, 2, 3, 4, 5, 6, 7]));
    let mut sent = Vec::new();
    while let Some(e) = ob.next_to_send() {
        let e = e.clone();
        let Verdict::Accept { hash } = ac.check(e.lsn, &e.prev, &e.space, &e.batch, &e.sig) else { panic!("{}", e.lsn) };
        ac.advance(e.lsn, hash);
        sent.push(e.lsn);
    }
    assert_eq!(sent, vec![8, 9, 10]);
    assert_eq!(ac.head(), head);
    assert_eq!(ob.on_ack(10, head), Ok(()));
    assert_eq!((ob.acked(), ob.hole(), ob.pending()), (10, 0, 0));
    // Overflow while the keeper is there but slow: the hole opens again; STATE at the floor closes it.
    for i in 11..=15u8 {
        journal.borrow_mut().push(("s".into(), vec![i]));
        ob.push("s", &[i]);
    }
    assert_eq!((ob.hole(), ob.pending()), (2, 3));
    assert!(ob.next_to_send().is_none(), "the window waits for the hole");
    let (_, h12) = chain::fold(journal.borrow().iter().take(12).map(|(s, b)| (s.as_str(), b.as_slice())));
    assert_eq!(ob.on_state(12, h12), Ok(Resume::FromWindow));
    assert_eq!((ob.acked(), ob.hole()), (12, 0));
    assert_eq!(ob.next_to_send().unwrap().lsn, 13);
}

/// Overflow on a live connection (`Detach`): an entry sent and then dropped from the window is
/// still acknowledged correctly, and a catch-up that the window outgrew continues from where it
/// stopped instead of jumping over the new hole.
#[test]
fn detach_while_sending_and_while_catching_up() {
    let node = key(1);
    let w = outbox::Window { max_entries: 2, max_bytes: 1 << 20, overflow: Overflow::Detach };
    let mut ob = Outbox::new("st", node.clone(), 0, GENESIS, w);
    let mut ac = Acceptor::new("st", node.public(), 0, GENESIS);
    let mut journal: Vec<(String, Vec<u8>)> = Vec::new();
    let mut push = |ob: &mut Outbox, i: u8| {
        journal.push(("s".into(), vec![i]));
        ob.push("s", &[i])
    };
    assert_eq!(ob.on_state(0, GENESIS), Ok(Resume::FromWindow));
    push(&mut ob, 1);
    push(&mut ob, 2);
    let sent: Vec<Entry> = core::iter::from_fn(|| ob.next_to_send().cloned()).collect();
    assert_eq!(sent.len(), 2);
    for e in &sent {
        let Verdict::Accept { hash } = ac.check(e.lsn, &e.prev, &e.space, &e.batch, &e.sig) else { panic!() };
        ac.advance(e.lsn, hash);
    }
    // 3 and 4 push 1 and 2 (sent, not yet acknowledged) out of the window.
    push(&mut ob, 3);
    push(&mut ob, 4);
    assert_eq!((ob.floor(), ob.is_synced()), (2, false));
    assert_eq!(ob.on_ack(1, sent[0].hash), Ok(()), "an ACK for a sent entry that left the window");
    assert_eq!(ob.on_ack(2, sent[1].hash), Ok(()));
    assert_eq!(ob.acked(), 2);
    assert_eq!(ob.next_to_send().map(|e| e.lsn), None, "not synced: the transport resyncs");
    // A catch-up from the keeper's position; the window outgrows it while it runs.
    ob.on_disconnect();
    for i in 5..=6 {
        push(&mut ob, i);
    }
    assert_eq!(ob.on_state(2, ac.head()), Ok(Resume::FromJournal { keeper: 2, keeper_hash: ac.head() }));
    let mut c = ob.begin_catchup_at(2, ac.head(), 2, ac.head()).unwrap();
    let catch = |ob: &mut Outbox, c: &mut Catchup, journal: &[(String, Vec<u8>)], ac: &mut Acceptor| {
        while let Some(lsn) = c.wanted() {
            let (space, batch) = &journal[lsn as usize - 1];
            if let Some(e) = c.step(&node, "st", space, batch).unwrap() {
                let Verdict::Accept { hash } = ac.check(e.lsn, &e.prev, &e.space, &e.batch, &e.sig) else { panic!("{}", e.lsn) };
                ac.advance(e.lsn, hash);
                ob.on_catchup_sent(e.lsn, e.hash);
            }
        }
        c.finish().unwrap();
    };
    let floor_then = c.floor();
    push(&mut ob, 7);
    push(&mut ob, 8);
    catch(&mut ob, &mut c, &journal, &mut ac);
    assert!(ob.floor() > floor_then, "the window moved on during the catch-up");
    let (k, h) = c.head();
    let mut c2 = ob.begin_catchup_at(k, h, k, h).unwrap();
    catch(&mut ob, &mut c2, &journal, &mut ac);
    ob.on_resynced();
    while let Some(e) = ob.next_to_send().cloned() {
        let Verdict::Accept { hash } = ac.check(e.lsn, &e.prev, &e.space, &e.batch, &e.sig) else { panic!("{}", e.lsn) };
        ac.advance(e.lsn, hash);
    }
    assert_eq!(ac.head(), ob.head(), "every batch once, in order");
    assert_eq!(ob.on_ack(8, ob.head()), Ok(()));
    assert_eq!((ob.acked(), ob.hole()), (8, 0));
}

/// A re-seed sets the replaced copy aside in `stale-*/`; only the newest `keep` stay.
#[test]
fn only_the_newest_stale_copies_stay() {
    let dir = std::env::temp_dir().join(std::format!("uno-repl-stale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, len) in [("stale-100", 10), ("stale-100-1", 20), ("stale-50", 30), ("stale-200", 40), ("stale-x", 5)] {
        std::fs::create_dir(dir.join(name)).unwrap();
        std::fs::write(dir.join(name).join("copy.000000.log"), vec![0u8; len]).unwrap();
    }
    std::fs::write(dir.join("copy.000000.log"), b"live").unwrap();
    assert_eq!(crate::copy::prune_stale(&dir, 1).unwrap(), 10 + 20 + 30);
    let mut left: std::vec::Vec<std::string::String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, ["copy.000000.log", "stale-200", "stale-x"], "the newest stays, the live copy and a name not ours are not touched");
    assert_eq!(crate::copy::prune_stale(&dir, 1).unwrap(), 0);
    assert_eq!(crate::copy::prune_stale(&dir, 0).unwrap(), 40);
    std::fs::remove_dir_all(&dir).unwrap();
}
