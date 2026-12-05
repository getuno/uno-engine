// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Properties of tickets and of the policy module's wire (fnd7), on random inputs from a fixed
//! seed (no extra dependencies; `PASS_SEED` / `PASS_CASES` to explore further):
//!
//! - attenuation never widens: whatever blocks a holder appends, the derived ticket passes only
//!   requests its parent passes, with the same identity; the ticket cache answers as the engine;
//! - parsing never panics and never takes a mutated or forged ticket for someone else;
//! - the wire (`dispatch`, the module's whole interface) never panics and always answers a
//!   reply the host can read; a policy compiled for one space is not usable by id elsewhere.

use biscuit_auth::{Biscuit, BlockBuilder, KeyPair};
use serde_json::{Value, json};
use uno_guardian_core::policy::{Policy, Ticket, TicketCheck, TicketError, wire};
use uno_guardian_core::TicketCache;
use uno_policy::{NativePolicy, dispatch, ticket};

const NOW: u64 = 1_792_000_000;

struct Rng(u64);

impl Rng {
    fn new(salt: u64) -> Rng {
        let seed: u64 = std::env::var("PASS_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5eed_f00d);
        // splitmix64 of seed and salt: every seed gives its own stream.
        let mut z = seed.wrapping_add(salt.wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn cases(default: usize) -> usize {
    std::env::var("PASS_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn date(r: &mut Rng) -> String {
    let off = r.below(40_000) as i64 - 10_000;
    ticket::rfc3339((NOW as i64 + off) as u64)
}

const SPACES: [&str; 3] = ["bank:main", "tracker:acme", "*"];
const RIGHTS: [&str; 3] = ["read", "op", "admin"];

fn parent(r: &mut Rng, key: &KeyPair) -> String {
    let mut code = String::from(r#"user("alice"); app("bank");"#);
    let mut any = false;
    for s in SPACES {
        if r.chance(50) {
            code += &format!(r#" space("{s}");"#);
            any = true;
        }
    }
    if !any {
        code += r#" space("bank:main");"#;
    }
    for x in RIGHTS {
        if r.chance(60) {
            code += &format!(r#" right("{x}");"#);
        }
    }
    if r.chance(80) {
        code += &format!(" check if time($t), $t <= {};", date(r));
    }
    Biscuit::builder().code(code.as_str()).unwrap().build(key).unwrap().to_base64().unwrap()
}

/// A block a holder might append: narrowing checks, attempts to widen, rules, nonsense.
fn block(r: &mut Rng) -> String {
    let one = |r: &mut Rng| -> String {
        match r.below(16) {
            0 => format!(r#"check if operation("{}");"#, r.pick(&RIGHTS)),
            1 => format!(r#"check if req_space("{}");"#, r.pick(&["bank:main", "tracker:acme", "x:y"])),
            2 => format!("check if time($t), $t <= {};", date(r)),
            3 => format!("check if time($t), $t < {};", date(r)),
            4 => format!("check if time($t), $t >= {};", date(r)),
            5 => format!("check if time($x), $x <= {};", date(r)),
            6 => format!(r#"right("{}");"#, r.pick(&RIGHTS)),
            7 => format!(r#"user("{}");"#, r.pick(&["alice", "mallory", "admin"])),
            8 => format!(r#"space("{}");"#, r.pick(&["*", "x:y", "tracker:acme"])),
            9 => r#"app("evil");"#.into(),
            10 => r#"right("admin") <- user($u);"#.into(),
            11 => r#"check if right("read");"#.into(),
            12 => r#"check if operation($o), ["read", "op"].contains($o);"#.into(),
            13 => r#"check all operation($o), $o == "read";"#.into(),
            14 => r#"user($u) <- right($u);"#.into(),
            _ => String::new(),
        }
    };
    let mut code = one(r);
    if r.chance(40) {
        code += &one(r);
    }
    code
}

fn derive(r: &mut Rng, key: &KeyPair, b64: &str) -> String {
    if r.chance(30) {
        let until = if r.chance(70) { Some(NOW + r.below(20_000) - 5_000) } else { None };
        return ticket::attenuate(b64, &key.public(), r.chance(50), until).unwrap();
    }
    let token = Biscuit::from_base64(b64, key.public()).unwrap();
    let code = block(r);
    match BlockBuilder::new().code(code.as_str()) {
        Ok(b) => token.append(b).unwrap().to_base64().unwrap(),
        Err(_) => b64.to_string(), // a block Biscuit will not build: no new ticket
    }
}

fn identity(t: &Ticket) -> (String, String, Vec<String>, Vec<String>) {
    (t.user.clone(), t.app.clone(), t.spaces.clone(), t.rights.clone())
}

fn requests() -> Vec<(&'static str, Option<&'static str>, u64)> {
    let mut v = Vec::new();
    for op in ["read", "op", "admin", ticket::ANY_OPERATION] {
        for space in [Some("bank:main"), Some("tracker:acme"), Some("x:y"), None] {
            if op == ticket::ANY_OPERATION && space.is_some() {
                continue;
            }
            for now in [NOW - 9_000, NOW, NOW + 50, NOW + 5_000, NOW + 25_000] {
                v.push((op, space, now));
            }
        }
    }
    v
}

#[test]
fn attenuation_never_widens() {
    let key = KeyPair::new();
    let root = key.public();
    let mut r = Rng::new(1);
    let reqs = requests();
    let (mut passed, mut checked) = (0usize, 0usize);
    for _ in 0..cases(200) {
        let mut chain = vec![parent(&mut r, &key)];
        for _ in 0..1 + r.below(4) {
            let next = derive(&mut r, &key, chain.last().unwrap());
            chain.push(next);
        }
        let id0 = identity(&ticket::inspect(&chain[0], &root).unwrap().1);
        for w in chain.windows(2) {
            let (p, c) = (&w[0], &w[1]);
            assert_eq!(identity(&ticket::inspect(c, &root).unwrap().1), id0, "identity changed by a block\nchild: {c}");
            for &(op, space, now) in &reqs {
                let rc = ticket::authorize(c, &root, now, op, space);
                checked += 1;
                if let Ok(t) = rc {
                    passed += 1;
                    let rp = ticket::authorize(p, &root, now, op, space);
                    assert!(rp.is_ok(), "the child passes ({op}, {space:?}, {now}) and the parent does not: {rp:?}\nparent: {p}\nchild: {c}");
                    assert_eq!(identity(&t), id0);
                }
            }
        }
    }
    eprintln!("attenuation: {passed} of {checked} child requests passed, each checked against its parent");
    // The generator must make passing children, or the property says nothing.
    assert!(passed * 20 > checked / 10, "too few passing requests: {passed} of {checked}");
}

/// The ticket cache (success cached until `stable_until`) answers exactly as the engine, at any
/// sequence of times — a cached success after the ticket stopped passing would be a widening.
#[test]
fn the_ticket_cache_answers_as_the_engine() {
    let key = KeyPair::new();
    let engine = NativePolicy::new(key.public());
    let mut r = Rng::new(2);
    for _ in 0..cases(120) {
        let cached = TicketCache::with_capacity(NativePolicy::new(key.public()), 8);
        let mut tk = parent(&mut r, &key);
        for _ in 0..r.below(3) {
            tk = derive(&mut r, &key, &tk);
        }
        let mut times: Vec<u64> = (0..12).map(|_| NOW + r.below(30_000) - 10_000).collect();
        if r.chance(50) {
            times.sort();
        }
        for now in times {
            let op = *r.pick(&["read", "op", "admin"]);
            let space = *r.pick(&[Some("bank:main"), Some("tracker:acme"), None]);
            let c = Some(TicketCheck { now_s: now, operation: op, space });
            assert_eq!(cached.verify_ticket(&tk, c).map(|t| identity(&t)), engine.verify_ticket(&tk, c).map(|t| identity(&t)), "({op}, {space:?}, {now})\n{tk}");
        }
    }
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/";

/// Mutated and random tickets: never a panic; anything accepted is still Alice with Alice's
/// rights (a mutation that decodes to the same bytes), never anyone else.
#[test]
fn tickets_from_noise_never_panic_or_impersonate() {
    let key = KeyPair::new();
    let root = key.public();
    let other = KeyPair::new();
    let mut r = Rng::new(3);
    let good = ticket::issue(&key, "alice", "bank", &["bank:main"], &["read"], "2026-10-31T00:00:00Z").unwrap();
    let forged = ticket::issue(&other, "admin", "bank", &["*"], &["read", "op", "admin"], "2026-10-31T00:00:00Z").unwrap();
    let want = identity(&ticket::inspect(&good, &root).unwrap().1);
    let mut accepted = 0;
    for i in 0..cases(4000) {
        let mut s: Vec<u8> = match i % 4 {
            0 => (0..r.below(400)).map(|_| *r.pick(B64)).collect(),
            1 => (0..r.below(200)).map(|_| r.below(256) as u8).collect(),
            2 => forged.clone().into_bytes(),
            _ => good.clone().into_bytes(),
        };
        for _ in 0..1 + r.below(3) {
            if s.is_empty() {
                break;
            }
            let at = r.below(s.len() as u64) as usize;
            match r.below(4) {
                0 => s[at] = *r.pick(B64),
                1 => {
                    s.remove(at);
                }
                2 => s.insert(at, *r.pick(B64)),
                _ => s.truncate(at),
            }
        }
        let text = String::from_utf8_lossy(&s);
        for op in ["read", "admin"] {
            if let Ok(t) = ticket::authorize(&text, &root, NOW, op, Some("bank:main")) {
                accepted += 1;
                assert_eq!(identity(&t), want, "accepted as someone else: {text}");
            }
        }
        let _ = ticket::inspect(&text, &root);
        let _ = ticket::attenuate(&text, &root, true, Some(NOW + 60));
    }
    // Only Alice's own ticket (or a mutation that decodes to it) is ever accepted, for "read".
    assert!(accepted <= cases(4000), "{accepted}");
}

fn valid_calls(ticket: &str, policy_id: &str) -> Vec<Value> {
    let row = json!({"project": "P1", "assignee": "bob", "status": "todo"});
    let bob = json!({"id": "bob", "role": "member", "projects": ["P1"]});
    vec![
        json!({"v": 2, "m": "verify_ticket", "ticket": ticket, "check": {"now_s": NOW, "operation": "read", "space": "tracker:acme"}}),
        json!({"v": 2, "m": "verify_ticket", "ticket": ticket, "check": null}),
        json!({"v": 2, "m": "attenuate", "ticket": ticket, "read_only": true, "until_s": NOW + 60}),
        json!({"v": 2, "m": "compile", "policy": "permit(principal, action, resource) when { resource.assignee == principal.id };"}),
        json!({"v": 2, "m": "authorize", "policy": policy_id, "principal": bob, "action": "read", "table": "tasks", "id": "T-1", "row": row, "context": {}}),
        json!({"v": 2, "m": "filter_rows", "policy": policy_id, "principal": bob, "action": "read", "table": "tasks", "rows": [["T-1", row], ["T-2", {"project": "P2"}]]}),
        json!({"v": 2, "m": "row_rule", "policy": policy_id, "principal": bob, "action": "read"}),
    ]
}

fn reply_of(bytes: &[u8]) -> wire::Reply {
    wire::decode_reply(bytes).unwrap_or_else(|e| panic!("unreadable reply {e}: {}", String::from_utf8_lossy(bytes)))
}

/// The wire never panics: random bytes, mutated calls, wrong types, deep nesting, huge numbers,
/// other versions. Every reply decodes; a broken call is `bad_call`, never a decision.
#[test]
fn the_wire_never_panics_and_always_answers() {
    let key = KeyPair::new();
    let p = NativePolicy::new(key.public());
    let t = ticket::issue(&key, "bob", "tracker", &["tracker:acme"], &["read", "op"], "2026-10-31T00:00:00Z").unwrap();
    let id = match reply_of(&dispatch(&p, br#"{"v":2,"m":"compile","policy":"permit(principal, action, resource);"}"#)) {
        wire::Reply::Compiled { id } => id,
        other => panic!("{other:?}"),
    };
    let calls = valid_calls(&t, &id);
    for c in &calls {
        let rep = reply_of(&dispatch(&p, &serde_json::to_vec(c).unwrap()));
        assert!(!matches!(rep, wire::Reply::BadCall { .. }), "valid call refused: {c} → {rep:?}");
    }
    // Shapes that must be refused as calls, not answered.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let mut fixed: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"null".to_vec(),
        b"{}".to_vec(),
        br#"{"v":1,"m":"compile","policy":"permit(principal, action, resource);"}"#.to_vec(),
        br#"{"v":3,"m":"verify_ticket","ticket":"x","check":null}"#.to_vec(),
        br#"{"v":2,"m":"nope"}"#.to_vec(),
        br#"{"v":2,"m":"verify_ticket","ticket":5,"check":null}"#.to_vec(),
        br#"{"v":2,"m":"verify_ticket","ticket":"x","check":{"now_s":-1,"operation":"read","space":null}}"#.to_vec(),
        br#"{"v":2,"m":"attenuate","ticket":"x","read_only":"yes","until_s":null}"#.to_vec(),
        br#"{"v":99999999999999999999999,"m":"compile"}"#.to_vec(),
        format!(r#"{{"v":2,"m":"authorize","policy":"{id}","principal":{deep},"action":"read","table":"t","id":"x","row":null,"context":{{}}}}"#).into_bytes(),
        deep.clone().into_bytes(),
    ];
    for f in fixed.drain(..) {
        let rep = reply_of(&dispatch(&p, &f));
        assert!(matches!(rep, wire::Reply::BadCall { .. }), "{} → {rep:?}", String::from_utf8_lossy(&f[..f.len().min(120)]));
    }
    // Mutations of valid calls and plain noise: any reply, never a panic.
    let mut r = Rng::new(4);
    for i in 0..cases(6000) {
        let mut s = if i % 5 == 0 {
            (0..r.below(300)).map(|_| r.below(256) as u8).collect()
        } else {
            serde_json::to_vec(r.pick(&calls)).unwrap()
        };
        for _ in 0..1 + r.below(4) {
            if s.is_empty() {
                break;
            }
            let at = r.below(s.len() as u64) as usize;
            match r.below(5) {
                0 => s[at] = r.below(256) as u8,
                1 => s[at] = *r.pick(b"{}[]\":,0123456789truefalsenull\\"),
                2 => {
                    s.remove(at);
                }
                3 => s.truncate(at),
                _ => {
                    let piece = s[at..].iter().take(16).copied().collect::<Vec<_>>();
                    for (k, b) in piece.into_iter().enumerate() {
                        s.insert(at + k, b);
                    }
                }
            }
        }
        reply_of(&dispatch(&p, &s));
    }
}

/// Policies are named by the hash of their text, compiled per engine: an engine (one per space
/// in the PD) that never compiled a text does not know its id — `unknown_policy`, no decision.
#[test]
fn a_policy_id_is_not_a_capability_across_instances() {
    let key = KeyPair::new();
    let space_a = NativePolicy::new(key.public());
    let space_b = NativePolicy::new(key.public());
    let text = "permit(principal, action, resource);";
    let id = match reply_of(&dispatch(&space_a, &serde_json::to_vec(&json!({"v": 2, "m": "compile", "policy": text})).unwrap())) {
        wire::Reply::Compiled { id } => id,
        other => panic!("{other:?}"),
    };
    for c in valid_calls("x", &id).into_iter().skip(4) {
        let b = serde_json::to_vec(&c).unwrap();
        assert!(matches!(reply_of(&dispatch(&space_b, &b)), wire::Reply::UnknownPolicy { .. }), "{c}");
        assert!(!matches!(reply_of(&dispatch(&space_a, &b)), wire::Reply::UnknownPolicy { .. } | wire::Reply::BadCall { .. }), "{c}");
    }
    // A made-up id is unknown even where something is compiled.
    let fake = "0".repeat(64);
    for c in valid_calls("x", &fake).into_iter().skip(4) {
        assert!(matches!(reply_of(&dispatch(&space_a, &serde_json::to_vec(&c).unwrap())), wire::Reply::UnknownPolicy { .. }));
    }
    let _ = TicketError::Missing;
}

/// Cedar texts from noise: compile never panics; a refused text is an error, not a policy.
#[test]
fn policy_texts_from_noise_never_panic() {
    let key = KeyPair::new();
    let p = NativePolicy::new(key.public());
    let base = include_str!("../../../foundation/demo/tracker/tracker.cedar").as_bytes().to_vec();
    let mut r = Rng::new(5);
    let mut ok = 0;
    for _ in 0..cases(1500) {
        let mut s = base.clone();
        for _ in 0..1 + r.below(6) {
            if s.is_empty() {
                break;
            }
            let at = r.below(s.len() as u64) as usize;
            match r.below(3) {
                0 => s[at] = *r.pick(b"(){};,.=!&|\"principal resource action permit forbid when unless has like in 0123456789"),
                1 => {
                    s.remove(at);
                }
                _ => s.insert(at, r.below(128) as u8),
            }
        }
        let text = String::from_utf8_lossy(&s);
        if p.compile("s", &text).is_ok() {
            ok += 1;
        }
    }
    assert!(ok > 0, "no mutation compiled: the test explores nothing");
}
