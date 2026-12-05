// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The history budget in bytes (`Config::history_bytes`, docs/DATA_MEMORY.md, variant A): a space
//! holds its share of the budget (the budget over all spaces, KV ones included) but never fewer
//! than its floor of entries; retries are recognised within what it holds; a restart and the
//! start's compaction see the same; without the budget nothing changes.

use serde_json::{Map, Value, json};
use uno_guardian_core::engine::HistoryBudget;
use uno_guardian_core::kv::{KvLimits, KvWrite};
use uno_guardian_core::*;

struct Fixed;
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_792_000_000_000
    }
}
struct NoRun;
impl OpRunner for NoRun {
    fn run(&self, _: &str, _: &str, _: &str, _: &Value) -> Result<Value, RunError> {
        Err(RunError::Unavailable("none".into()))
    }
}
impl Upstream for NoRun {
    fn run(&self, _: &str, _: &str, _: &[u8], _: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        Err(RunError::Unavailable("none".into()))
    }
}
struct Open;
impl Policy for Open {
    fn verify_ticket(&self, _: &str, _: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        Ok(Ticket {
            user: "u".into(),
            app: "app".into(),
            spaces: vec!["*".into()],
            rights: vec!["read".into(), "op".into(), "admin".into()],
            blocks: 1,
            expires: None,
            effective: Effective::default(),
            stable_until: None,
        })
    }
    fn attenuate(&self, _: &str, _: bool, _: Option<u64>) -> Result<String, TicketError> {
        Err(TicketError::Missing)
    }
    fn compile(&self, _: &str, policy: &str) -> Result<PolicyId, CompileError> {
        Ok(uno_guardian_core::policy::policy_id(policy))
    }
    fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        true
    }
}

type G = Guardian<MemStore<MemSink>, NoRun, NoRun, Fixed, Open>;

fn guardian(cfg: Config) -> G {
    Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed, Open, cfg)
}

fn req(method: &str, path: &str, body: &Value) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("authorization".into(), "Bearer t".into()), ("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

fn create(g: &G, space: &str) {
    let def = json!({"policy": "permit(principal, action, resource);", "tables": {"notes": {}}});
    assert_eq!(g.handle(&req("PUT", &format!("/v1/spaces/{space}"), &def)).status, 200);
}

/// A builtin insert of a ~1 KB row with retry id `id`: its position.
fn insert(g: &G, space: &str, row: usize, id: &str) -> u64 {
    let body = json!({"op": "insert", "args": {"table": "notes", "id": format!("n-{row}"), "row": {"text": "x".repeat(1000)}}, "id": id});
    let r = g.handle(&req("POST", &format!("/v1/spaces/{space}/op"), &body));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    v["pos"].as_u64().unwrap()
}

/// Entries and the history in bytes (as the ceiling counts them) `space` holds, from the store.
fn held(g: &G, space: &str) -> (u64, u64) {
    let (mut n, mut b) = (0, 0);
    for what in ["j", "i"] {
        for (k, v) in g.store.scan(&format!("s/{space}/{what}/")).unwrap() {
            n += (what == "j") as u64;
            b += KEY_COST + (k.len() + v.len()) as u64;
        }
    }
    (n, b)
}

#[test]
fn the_budget_parses() {
    use HistoryBudget::*;
    for (s, b) in [("", Off), ("0", Off), ("off", Off), ("0/8", Off), ("1/8", Share(1, 8)), ("8/8", Share(8, 8)), ("64", Mib(64)), ("8192", Mib(8192))] {
        assert_eq!(HistoryBudget::parse(s), Ok(b), "{s:?}");
    }
    for s in ["9/8", "1/0", "x", "1/8x", "/8", "1/", "-1", "1.5", "99999999999999"] {
        assert!(HistoryBudget::parse(s).is_err(), "{s:?}");
    }
    assert_eq!(Share(1, 8).bytes(80 << 20), 10 << 20);
    assert_eq!(Share(1, 8).bytes(0), 0, "no ceiling: no share");
    assert_eq!(Mib(16).bytes(0), 16 << 20);
    assert_eq!(Off.bytes(1 << 30), 0);
    // the build's variable: unset or empty — the node's default 1/8; 0/off — none
    assert_eq!(HistoryBudget::of_build(None), Ok(Share(1, 8)));
    assert_eq!(HistoryBudget::of_build(Some("")), Ok(Share(1, 8)));
    assert_eq!(HistoryBudget::of_build(Some("0")), Ok(Off));
    assert_eq!(HistoryBudget::of_build(Some("off")), Ok(Off));
    assert_eq!(HistoryBudget::of_build(Some("1/4")), Ok(Share(1, 4)));
    assert_eq!(HistoryBudget::of_build(Some("64")), Ok(Mib(64)));
    assert!(HistoryBudget::of_build(Some("9/8")).is_err());
}

/// The node's defaults: the history budget 1/8 of the room
/// for the view, at least 256 entries a space, the KV window 16 with a 256 MiB guardian heap
/// and 64 with 8 GiB (the KV floor 16 under the budget either way); without a heap — as before.
#[test]
fn the_node_defaults_are_the_directors() {
    use uno_guardian_core::engine::{HISTORY_BUDGET, history_kv_for_heap};
    const MIB: u64 = 1 << 20;
    // the reserve with a copy: 128 MiB (docs/DATA_MEMORY.md §2)
    let room = |heap: u64| Limits::for_node(heap, 128 * MIB, false, 0).heap;
    assert_eq!(HISTORY_BUDGET, HistoryBudget::Share(1, 8));
    let small = Config::for_node(256 * MIB, room(256 * MIB));
    assert_eq!(small.history_bytes, room(256 * MIB) / 8);
    assert!((13_000_000..14_000_000).contains(&small.history_bytes), "256 MiB: {} bytes of budget", small.history_bytes);
    assert_eq!((small.history_kv, small.history_kv_min, small.history_min), (16, 16, 256));
    let large = Config::for_node(8192 * MIB, room(8192 * MIB));
    assert_eq!(large.history_bytes, room(8192 * MIB) / 8);
    assert!(large.history_bytes > 800_000_000, "8 GiB: {} bytes of budget", large.history_bytes);
    assert_eq!((large.history_kv, large.history_kv_min, large.history_min), (64, 16, 256));
    // the threshold: 1 GiB
    assert_eq!((history_kv_for_heap(1024 * MIB - 1), history_kv_for_heap(1024 * MIB), history_kv_for_heap(0)), (16, 64, 64));
    // without a ceiling: no budget (a share of nothing)
    assert_eq!(Config::for_node(0, 0).history_bytes, 0);
    let d = Config::default();
    assert_eq!((d.history_bytes, d.history_kv), (0, 64), "no heap: the windows in entries as before");
    // the knobs: BUDGET=0 alone gives back the node as before 11.11 (no budget, KV 64); KV=N wins
    let strict = Config::for_build(HistoryBudget::Off, None, 256 * MIB, room(256 * MIB));
    assert_eq!((strict.history_bytes, strict.history_kv, strict.history_min), (0, 64, 256));
    let kv16 = Config::for_build(HistoryBudget::Off, Some(16), 256 * MIB, room(256 * MIB));
    assert_eq!((kv16.history_bytes, kv16.history_kv), (0, 16));
    let big = Config::for_build(HistoryBudget::Share(1, 8), Some(16), 8192 * MIB, room(8192 * MIB));
    assert_eq!((big.history_bytes, big.history_kv), (large.history_bytes, 16));
    let mib = Config::for_build(HistoryBudget::Mib(64), None, 256 * MIB, room(256 * MIB));
    assert_eq!((mib.history_bytes, mib.history_kv), (64 * MIB, 16));
    // at 256 MiB one space of 1 KB rows keeps what it kept before (its history is under the budget)
    let g = guardian(small);
    create(&g, "app:a");
    for i in 0..300 {
        insert(&g, "app:a", i, &format!("d-{i}"));
    }
    assert_eq!(held(&g, "app:a").0, 301);
}

#[test]
fn without_the_budget_nothing_changes() {
    let g = guardian(Config::default());
    assert_eq!(g.history_share(), None);
    create(&g, "app:a");
    for i in 0..300 {
        insert(&g, "app:a", i, &format!("w-{i}"));
    }
    assert_eq!(held(&g, "app:a").0, 301, "one space, window 4096: every entry stays");
}

/// 8 spaces of 1 KB inserts: each holds its share of the budget (± one entry), not its window
/// of 4096; the node's history stays within the budget; the cached measure is the store's.
#[test]
fn each_space_holds_its_share() {
    const BUDGET: u64 = 8 * 64 << 10;
    let g = guardian(Config { history_bytes: BUDGET, history_min: 4, ..Config::default() });
    let names: Vec<String> = (0..8).map(|s| format!("app:s{s}")).collect();
    for sp in &names {
        create(&g, sp);
        for i in 0..200 {
            insert(&g, sp, i, &format!("w-{i}"));
        }
    }
    let share = g.history_share().unwrap();
    assert_eq!(share, BUDGET / 8);
    // The first spaces filled a share of the budget over fewer spaces: the start's compaction
    // brings them in (as with the windows in entries).
    g.compact_all(256).unwrap();
    let mut total = 0;
    for sp in &names {
        let (n, b) = held(&g, sp);
        assert_eq!(g.history_held(sp).unwrap(), b, "{sp}: the cached measure is the store's");
        assert!(b <= share, "{sp}: {b} > {share}");
        assert!(b + 3000 > share, "{sp}: {b} is more than an entry below {share}");
        assert!(n >= 4 && n < 200, "{sp}: {n} entries");
        total += b;
    }
    assert!(total <= BUDGET, "{total} > {BUDGET}");
    // Writing on keeps the share.
    for i in 200..260 {
        insert(&g, "app:s3", i, &format!("w-{i}"));
        assert!(held(&g, "app:s3").1 <= share);
    }
}

/// A budget smaller than the floor: each space still holds its last `history_min` entries.
#[test]
fn the_floor_wins_over_the_budget() {
    let g = guardian(Config { history_bytes: 1, history_min: 16, ..Config::default() });
    for sp in ["app:a", "app:b"] {
        create(&g, sp);
        for i in 0..100 {
            insert(&g, sp, i, &format!("w-{i}"));
        }
    }
    g.compact_all(256).unwrap();
    assert_eq!(held(&g, "app:a").0, 16);
    assert_eq!(held(&g, "app:b").0, 16);
}

/// A retry inside what the space holds answers its entry; one whose entry left (by bytes) is a
/// new request; a restart from the journal holds the same and answers the same.
#[test]
fn retries_within_what_is_held() {
    let g = guardian(Config { history_bytes: 40 << 10, history_min: 4, ..Config::default() });
    create(&g, "app:a");
    let mut last = 0;
    for i in 0..100 {
        last = insert(&g, "app:a", i, &format!("w-{i}"));
    }
    let (n, b) = held(&g, "app:a");
    assert!(b <= 40 << 10 && n < 20, "{n} entries, {b} bytes");
    // The latest ids are held: a replay, nothing written.
    assert_eq!(insert(&g, "app:a", 99, "w-99"), last);
    // Held: positions last + 1 - n ..= last, the inserts w-(100 - n) ..= w-99 (w-k at k + 1).
    let oldest = 100 - n;
    assert_eq!(insert(&g, "app:a", oldest as usize, &format!("w-{oldest}")), last + 1 - n, "the oldest id held");
    // w-0 left: committed again (a new row id, so the insert goes through).
    assert_eq!(insert(&g, "app:a", 1000, "w-0"), last + 1, "w-0 left what is held: a new request");
    last += 1;

    let (r, _) = MemStore::with_sink(MemSink::from_batches(g.store.sink().batches())).unwrap();
    let g2: G = Guardian::new(r, NoRun, NoRun, Fixed, Open, g.config.clone());
    assert_eq!(held(&g2, "app:a"), held(&g, "app:a"));
    assert_eq!(g2.history_held("app:a").unwrap(), held(&g, "app:a").1);
    assert_eq!(insert(&g2, "app:a", 1000, "w-0"), last, "the retry recorded before the restart");
}

/// A store written without the budget: the start's compaction brings each space down to its share.
#[test]
fn the_start_compacts_to_the_budget() {
    let g = guardian(Config::default());
    create(&g, "app:a");
    for i in 0..200 {
        insert(&g, "app:a", i, &format!("w-{i}"));
    }
    assert_eq!(held(&g, "app:a").0, 201);
    let (r, _) = MemStore::with_sink(MemSink::from_batches(g.store.sink().batches())).unwrap();
    let g2: G = Guardian::new(r, NoRun, NoRun, Fixed, Open, Config { history_bytes: 64 << 10, history_min: 4, ..Config::default() });
    let (_, moved) = g2.compact_all(256).unwrap();
    let (n, b) = held(&g2, "app:a");
    assert!(b <= 64 << 10 && b + 3000 > 64 << 10, "{n} entries, {b} bytes");
    assert_eq!(moved, 201 - n);
    let v: Value = serde_json::from_slice(&g2.handle(&req("GET", "/v1/spaces/app:a/verify", &Value::Null)).body).unwrap();
    assert_eq!((v["ok"].clone(), v["base"].clone()), (json!(true), json!(201 - n)));
}

/// KV accounts count in the budget: an account holds its share, at least `history_kv_min` of its
/// last writes; without the budget its window of 64 (`history_kv`, now a knob).
#[test]
fn kv_accounts_share_the_budget() {
    let lim = KvLimits { bytes: 1 << 40, value_max: 1 << 20, ..KvLimits::default() };
    let put = |g: &G, a: u64, i: usize| {
        let value = vec![b'a'; 1000];
        g.kv_write(a, "default", &format!("k{i:05}"), KvWrite::Put { value: &value, ttl: None, if_version: None }, &format!("p-{a}-{i}"), "test", &lim).unwrap();
    };
    let run = |cfg: Config| {
        let g = guardian(cfg);
        for a in 1..=4 {
            g.kv_create_ns(a, "default", "test", &lim).unwrap();
            for i in 0..100 {
                put(&g, a, i);
            }
        }
        g.compact_all(256).unwrap();
        g
    };
    let g = run(Config::default());
    assert_eq!(held(&g, "kv:1").0, 64, "outside the budget: the KV window");
    let g = run(Config { history_kv: 16, ..Config::default() });
    assert_eq!(held(&g, "kv:1").0, 16, "the KV window is a knob");
    let g = run(Config { history_bytes: 4 * (96 << 10), ..Config::default() });
    let share = g.history_share().unwrap();
    assert_eq!(share, 96 << 10, "4 KV spaces share the budget");
    for a in 1..=4 {
        let (n, b) = held(&g, &format!("kv:{a}"));
        assert!(b <= share && n >= 16 && n < 64, "kv:{a}: {n} entries, {b} bytes");
    }
    let g = run(Config { history_bytes: 1, ..Config::default() });
    assert_eq!(held(&g, "kv:2").0, 16, "the KV floor");
}
