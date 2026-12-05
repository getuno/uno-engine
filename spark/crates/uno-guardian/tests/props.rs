// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Security properties of the guardian, checked over random inputs (proptest, fixed seeds).
//!
//! Each property is one promise of M1_SPEC §2–5, §12 and of NO_GOD_MODE («a capability on every
//! call, deny by default»), stated against an independent oracle written here (who may read a
//! row, which writes an op declared, what the invariants say), not against the guardian's own
//! code. The guardian runs as hosts N and S build it: `MemStore`, the native engine behind the
//! ticket cache and row rules (`HostPolicy`). Op cells are adversarial: a cell answers whatever
//! the test tells it (`args.set`), as untrusted code may.
//!
//! - `PROPS_SEED=<u64>` explores another stream (default fixed: reruns are identical);
//! - `PROPS_SCALE=<n>` multiplies every case count (default 1; the suite runs in about a minute
//!   in debug).
//!
//! | property | guarantees | spec |
//! |---|---|---|
//! | `narrowing_never_widens` | a ticket with blocks appended passes no request its parent fails, as the same user | §4 |
//! | `bad_tickets_get_nothing` | an expired, foreign, wrong-space, right-less, narrowed or missing ticket gets `403` on every route; nothing runs, nothing is written | §4, §6 |
//! | `rows_visible_only_by_policy` | `query` returns exactly the rows Cedar lets the caller read (`where` included); no hidden row's content in any answer | §4 |
//! | `writes_only_what_it_declared` | a committed op changed only rows and fields its `writes` resolve to, only with its Cedar permit; a refused one changed nothing | §5 |
//! | `invariants_hold_and_refusals_change_nothing` | under any sequence of ops every stored row satisfies the space's invariants, the chain verifies, a refused op leaves store and head as they were | §2, §3 |
//! | `retries_are_idempotent` | the same id with the same call answers the same `pos/hash` and commits nothing; with another call `409 id_reused`, nothing committed | §2 |
//! | `tampering_is_detected` | any change to a committed entry, a row, or the journal's length is reported by `verify` | §2, §3 |
//! | `wire_and_native_decide_alike` | the policy over the module's wire messages (as in the PD) and the native one, and the row rules, give the same decisions | §12 |
//! | `a_failing_engine_never_grants` | with the policy engine failing at random, no answer shows a row or commits an op the working engine would refuse | §12 |
//! | `run_hands_code_a_narrower_ticket` | `/v1/run` gives code a ticket that reads at most what the caller's reads, never writes, and expires within 60 s | §6 |
//! | `batch_encoding_round_trips` | a commit as the journal sink stores it reads back as exactly its writes, in order; any bytes decode without a panic, and what decodes has one encoding | §13.4 |

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use proptest::prelude::*;
use proptest::test_runner::{Config as PtConfig, RngAlgorithm, TestCaseError, TestRng, TestRunner};
use serde_json::{Map, Value, json};
use uno_guardian::biscuit_auth::{Biscuit, BlockBuilder, KeyPair};
use uno_guardian::policy::{Policy, Resource, TicketCheck};
use uno_guardian::store::{Batch, Write};
use uno_guardian::{Clock, Config, Guardian, MemStore, MsgPolicy, NativePolicy, OpRunner, Request, Response, RowRules, RunError, Store, TicketCache, Upstream, UpstreamReply, engine, ticket};

// ---- the runner ----

fn seed(name: &str) -> [u8; 32] {
    let base: u64 = std::env::var("PROPS_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5eed_6a2d_1a4e);
    // FNV-1a of the property name: each property its own stream, stable across runs.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&base.to_le_bytes());
    s[8..16].copy_from_slice(&h.to_le_bytes());
    s
}

fn scaled(cases: u32) -> u32 {
    cases * std::env::var("PROPS_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// Runs `test` on `cases` inputs of `strat` from the property's fixed seed; a failure panics
/// with the shrunk input.
fn check<S: Strategy>(name: &str, cases: u32, strat: S, test: impl Fn(S::Value) -> Result<(), TestCaseError>)
where
    S::Value: Debug,
{
    let cases = scaled(cases);
    let cfg = PtConfig { cases, failure_persistence: None, max_shrink_iters: 200, ..PtConfig::default() };
    let mut runner = TestRunner::new_with_rng(cfg, TestRng::from_seed(RngAlgorithm::ChaCha, &seed(name)));
    if let Err(e) = runner.run(&strat, test) {
        panic!("{name}: {e}");
    }
    eprintln!("{name}: {cases} random cases passed");
}

// ---- the world: a space, its policy, an adversarial op cell ----

const NOW_MS: u64 = 1_792_000_000_000; // 2026-10-15
const NOW: u64 = NOW_MS / 1000;
const EXPIRES: &str = "2026-10-31T00:00:00Z";
const SP: &str = "props:a";

/// Who may do what, in Cedar. The oracle below says the same in Rust ([`visible`], [`may_op`]).
const POLICY: &str = r#"
permit(principal == User::"admin", action, resource);
permit(principal, action == Action::"read", resource) when { resource has owner && resource.owner == principal.id };
permit(principal, action == Action::"read", resource) when { resource.table == "accounts" && principal has role && principal.role == "auditor" };
forbid(principal, action == Action::"read", resource) when { resource has sealed && resource.sealed == true && principal != User::"admin" };
permit(principal, action == Action::"op:move", resource) when { resource has owner && resource.owner == principal.id };
permit(principal, action == Action::"op:scribble", resource) when { resource.table == "notes" };
permit(principal, action in [Action::"insert", Action::"update", Action::"delete"], resource)
  when { resource.table == "notes" && resource has owner && resource.owner == principal.id };
"#;

fn space_def() -> Value {
    json!({
        "tables": {
            "accounts": {"invariants": ["required owner", "balance >= 0"]},
            "notes": {"invariants": []},
            "members": {"invariants": ["required role", "role in [\"member\", \"auditor\"]"]},
        },
        "policy": POLICY,
        "ops": {
            "move": {"reads": ["accounts/{from}", "accounts/{to}"], "writes": ["accounts/{from}.balance", "accounts/{to}.balance"], "lang": "js", "code": "// adversarial"},
            "scribble": {"reads": ["notes/{n}"], "writes": ["notes/{n}.*"], "lang": "js", "code": "// adversarial"},
        },
    })
}

const USERS: [&str; 4] = ["alice", "bob", "carol", "dave"];

/// `members/<user>.role` as seeded (dave has no members row).
fn role(user: &str) -> Option<&'static str> {
    match user {
        "alice" | "bob" => Some("member"),
        "carol" => Some("auditor"),
        _ => None,
    }
}

/// The read policy, independently: admin reads all; a sealed row nobody else; otherwise the
/// owner, and auditors every account. `table` is the row's real table (a `table` field in the
/// row must not count).
fn visible(user: &str, table: &str, row: &Map<String, Value>) -> bool {
    if user == "admin" {
        return true;
    }
    if row.get("sealed") == Some(&json!(true)) {
        return false;
    }
    row.get("owner") == Some(&json!(user)) || (table == "accounts" && role(user) == Some("auditor"))
}

/// `op:<name>`'s permit on the first row of its reads (`None`: the row does not exist).
fn may_op(user: &str, op: &str, first: Option<&Map<String, Value>>) -> bool {
    user == "admin"
        || match op {
            "move" => first.is_some_and(|r| r.get("owner") == Some(&json!(user))),
            "scribble" => true,
            _ => false,
        }
}

/// The op cell: answers what `args.cell` says, with `args.set` as its `set` — anything at all.
#[derive(Default)]
struct Cell {
    calls: AtomicUsize,
}

impl OpRunner for Cell {
    fn run(&self, _lang: &str, _hash: &str, _code: &str, input: &Value) -> Result<Value, RunError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let args = &input["args"];
        Ok(match args["cell"].as_str().unwrap_or("set") {
            "check" => json!({"ok": false, "error": "check_failed", "message": "refused"}),
            "fail" => json!({"ok": false, "error": "op_failed", "message": "boom"}),
            "down" => return Err(RunError::Unavailable("down".into())),
            "shape" => json!({"weird": true}),
            _ => json!({"ok": true, "set": args.get("set").cloned().unwrap_or(json!({}))}),
        })
    }
}

/// `/v1/run`'s executor: keeps the ticket it was handed.
#[derive(Default)]
struct Up {
    calls: AtomicUsize,
    tickets: Mutex<Vec<String>>,
}

impl Upstream for Up {
    fn run(&self, _lang: &str, _code: &str, body: &[u8], _loopback: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let v: Value = serde_json::from_slice(body).unwrap_or_default();
        self.tickets.lock().unwrap().push(v["ticket"].as_str().unwrap_or_default().to_string());
        Ok(UpstreamReply { status: 200, content_type: Some("application/json".into()), headers: vec![], body: b"{}".to_vec() })
    }
}

struct Clk;

impl Clock for Clk {
    fn now_ms(&self) -> u64 {
        NOW_MS
    }
}

fn key() -> &'static KeyPair {
    static K: OnceLock<KeyPair> = OnceLock::new();
    K.get_or_init(KeyPair::new)
}

fn foreign_key() -> &'static KeyPair {
    static K: OnceLock<KeyPair> = OnceLock::new();
    K.get_or_init(KeyPair::new)
}

/// A ticket of `user` for [`SP`] (cached: signing is the slow part of a case).
fn tk(user: &str, rights: &[&str]) -> String {
    static C: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let k = format!("{user}|{}", rights.join(","));
    let mut c = C.get_or_init(Default::default).lock().unwrap();
    c.entry(k).or_insert_with(|| ticket::issue(key(), user, "props", &[SP], rights, EXPIRES).unwrap()).clone()
}

const ALL: [&str; 3] = ["read", "op", "admin"];

fn request(method: &str, path: &str, ticket: Option<&str>, body: Option<&Value>) -> Request {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
    if let Some(t) = ticket {
        headers.push(("authorization".into(), format!("Bearer {t}")));
    }
    Request { method: method.into(), path: path.into(), query: query.into(), headers, body: body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default() }
}

type G<S> = Guardian<S, Cell, Up, Clk>;

fn guardian<S: Store>(store: S) -> G<S> {
    Guardian::new(store, Cell::default(), Up::default(), Clk, Config { root: key().public(), public_url: Some("https://fnd.example".into()) })
}

type Rows = BTreeMap<(String, String), Map<String, Value>>;

struct World<S: Store> {
    g: G<S>,
    next_id: AtomicU64,
}

impl<S: Store> World<S> {
    /// The space, its members, then `rows` inserted by the admin (the ones its invariants refuse
    /// are left out).
    fn new(store: S, rows: &[(String, String, Value)]) -> World<S> {
        let w = World { g: guardian(store), next_id: AtomicU64::new(0) };
        let r = w.call("PUT", &format!("/v1/spaces/{SP}"), Some(&w.admin()), Some(&space_def()));
        assert_eq!(r.status, 200, "{}", body(&r));
        for u in ["alice", "bob", "carol"] {
            let r = w.insert("admin", "members", u, json!({"role": role(u), "name": u}));
            assert_eq!(r.status, 200, "{}", body(&r));
        }
        for (t, id, row) in rows {
            w.insert("admin", t, id, row.clone());
        }
        w
    }

    fn admin(&self) -> String {
        tk("admin", &ALL)
    }

    fn call(&self, method: &str, path: &str, ticket: Option<&str>, body: Option<&Value>) -> Response {
        self.g.handle(&request(method, path, ticket, body))
    }

    fn fresh_id(&self) -> String {
        format!("x{}", self.next_id.fetch_add(1, Ordering::SeqCst))
    }

    fn op_as(&self, user: &str, op: &str, args: Value) -> Response {
        let id = self.fresh_id();
        self.call("POST", &format!("/v1/spaces/{SP}/op"), Some(&tk(user, &ALL)), Some(&json!({"op": op, "args": args, "id": id})))
    }

    fn insert(&self, user: &str, table: &str, id: &str, row: Value) -> Response {
        self.op_as(user, "insert", json!({"table": table, "id": id, "row": row}))
    }

    fn query(&self, user: &str, body: &Value) -> Response {
        self.call("POST", &format!("/v1/spaces/{SP}/query"), Some(&tk(user, &ALL)), Some(body))
    }

    /// Every key and value of the store: what «nothing changed» compares.
    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        self.g.store.scan("").unwrap()
    }

    fn rows(&self) -> Rows {
        let mut out = Rows::new();
        for t in ["accounts", "notes", "members", "other"] {
            for (id, r) in self.g.table_rows(SP, t).unwrap() {
                out.insert((t.to_string(), id), r);
            }
        }
        out
    }

    fn head_pos(&self) -> u64 {
        self.g.settle(SP).unwrap().map(|(h, _)| h.pos).unwrap_or(0)
    }

    fn verified(&self) -> bool {
        matches!(self.g.verify(SP), Ok(v) if v["ok"] == true && v["pos"] == json!(self.head_pos()))
    }
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn code(r: &Response) -> String {
    r.json_body()["error"].as_str().unwrap_or_default().to_string()
}

// ---- generators ----

fn user() -> impl Strategy<Value = &'static str> {
    prop_oneof![3 => Just("alice"), 1 => Just("bob"), 1 => Just("carol"), 1 => Just("dave")]
}

fn owner_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        4 => prop::sample::select(&USERS[..]).prop_map(|u| json!(u)),
        1 => Just(json!("")),
        1 => Just(json!(7)),
        1 => Just(Value::Null),
    ]
}

/// A row as an attacker of the policy would shape it: owners of every type, a sealed flag that
/// is not always a boolean, a `table` field claiming another table, Cedar's `__entity` escape.
fn row_value() -> impl Strategy<Value = Map<String, Value>> {
    (
        prop::option::weighted(0.85, owner_value()),
        prop::option::of(prop_oneof![Just(json!(true)), Just(json!(false)), Just(json!("true"))]),
        prop::option::weighted(0.8, prop_oneof![4 => (-5i64..100).prop_map(|n| json!(n)), 1 => Just(json!("ten")), 1 => Just(json!(2.5))]),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(owner, sealed, balance, spoof_table, entity)| {
            let mut m = Map::new();
            if let Some(o) = owner {
                m.insert("owner".into(), o);
            }
            if let Some(s) = sealed {
                m.insert("sealed".into(), s);
            }
            if let Some(b) = balance {
                m.insert("balance".into(), b);
            }
            if spoof_table {
                m.insert("table".into(), json!("accounts"));
            }
            if entity {
                m.insert("owner_ref".into(), json!({"__entity": {"type": "User", "id": "carol"}}));
            }
            m
        })
}

/// Rows the admin seeds; each carries a marker no answer may show to someone who cannot read it.
fn seed_rows() -> impl Strategy<Value = Vec<(String, String, Value)>> {
    prop::collection::vec((prop::sample::select(&["accounts", "notes"][..]), 0u8..8, row_value(), any::<bool>()), 2..14).prop_map(|v| {
        v.into_iter()
            .map(|(t, i, mut row, alice)| {
                // Alice (the most frequent caller) owns a good share, so rows do get shown.
                if alice && row.contains_key("owner") {
                    row.insert("owner".into(), json!("alice"));
                }
                let id = format!("r{i}");
                row.insert("memo".into(), json!(marker(t, &id)));
                (t.to_string(), id, Value::Object(row))
            })
            .collect()
    })
}

fn marker(table: &str, id: &str) -> String {
    format!("SECRET~{table}~{id}")
}

// ---- 1. narrowing ----

/// A block a holder may append: narrowing checks, and attempts to widen or impersonate.
fn block() -> impl Strategy<Value = String> {
    let date = (-200i64..400).prop_map(|d| ticket::rfc3339((NOW as i64 + d) as u64));
    prop_oneof![
        prop::sample::select(&ALL[..]).prop_map(|o| format!("check if operation(\"{o}\");")),
        prop::sample::select(&[SP, "other:x"][..]).prop_map(|s| format!("check if req_space(\"{s}\");")),
        date.prop_map(|d| format!("check if time($t), $t <= {d};")),
        prop::sample::select(&ALL[..]).prop_map(|r| format!("right(\"{r}\");")),
        Just("user(\"admin\");".to_string()),
        Just("space(\"*\");".to_string()),
        Just("right(\"admin\") <- user($u);".to_string()),
    ]
}

#[derive(Debug, Clone)]
enum Step {
    /// The guardian's own narrowing (`Policy::attenuate`).
    Attenuate { read_only: bool, until: Option<i64> },
    Block(String),
}

fn derive_step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (any::<bool>(), prop::option::of(-100i64..200)).prop_map(|(read_only, until)| Step::Attenuate { read_only, until }),
        block().prop_map(Step::Block),
    ]
}

/// A parent ticket: some rights, some spaces (`*` too), an expiry around now.
fn parent_ticket() -> impl Strategy<Value = (Vec<&'static str>, Vec<&'static str>, i64)> {
    (
        prop::sample::subsequence(&ALL[..], 0..=3),
        prop::sample::subsequence(&[SP, "other:x", "*"][..], 1..=3),
        prop_oneof![Just(-1000i64), Just(150i64), Just(1_000_000i64)],
    )
}

fn issue_parent(user: &str, rights: &[&str], spaces: &[&str], exp: i64) -> String {
    let mut code = format!("user(\"{user}\"); app(\"props\");");
    for s in spaces {
        code += &format!(" space(\"{s}\");");
    }
    for r in rights {
        code += &format!(" right(\"{r}\");");
    }
    code += &format!(" check if time($t), $t <= {};", ticket::rfc3339((NOW as i64 + exp) as u64));
    Biscuit::builder().code(code.as_str()).unwrap().build(key()).unwrap().to_base64().unwrap()
}

fn apply_step(b64: &str, s: &Step) -> String {
    match s {
        Step::Attenuate { read_only, until } => ticket::attenuate(b64, &key().public(), *read_only, until.map(|d| (NOW as i64 + d) as u64)).unwrap(),
        Step::Block(code) => {
            let t = Biscuit::from_base64(b64, key().public()).unwrap();
            t.append(BlockBuilder::new().code(code.as_str()).unwrap()).unwrap().to_base64().unwrap()
        }
    }
}

/// Requests that touch nothing after the ticket check (they fail later, or only read), so a
/// ticket's answers can be compared on one world.
fn probes() -> Vec<(&'static str, String, Option<Value>)> {
    vec![
        ("GET", "/v1/whoami".into(), None),
        ("GET", format!("/v1/spaces/{SP}/head"), None),
        ("GET", format!("/v1/spaces/{SP}/verify"), None),
        ("GET", format!("/v1/spaces/{SP}/log"), None),
        ("GET", format!("/v1/spaces/{SP}/log?mine=1"), None),
        ("POST", format!("/v1/spaces/{SP}/query"), Some(json!({"table": "accounts"}))),
        ("POST", format!("/v1/spaces/{SP}/op"), Some(json!({"op": "no_such_op", "args": {}, "id": "probe"}))),
        ("PUT", format!("/v1/spaces/{SP}"), Some(json!({"tables": 5}))),
        ("POST", "/v1/run".into(), Some(json!({"lang": "js"}))),
        ("GET", "/v1/spaces/other:x/head".into(), None),
    ]
}

/// The ticket was not let through: refused as a ticket (not later, by the request itself).
fn refused(r: &Response) -> bool {
    r.status == 403 && ["ticket_invalid", "ticket_expired", "wrong_space"].contains(&code(r).as_str())
}

/// §4 "Attenuation — ordinary Biscuit blocks without a server": whatever blocks a holder appends (narrowing
/// checks, facts claiming more rights, another user, every space, rules), the derived ticket
/// passes no request its parent does not, on every route, and speaks for the same user.
#[test]
fn narrowing_never_widens() {
    let w = World::new(MemStore::new(), &[]);
    let probes = probes();
    let passed = AtomicUsize::new(0);
    let strat = (parent_ticket(), prop::collection::vec(derive_step(), 1..4));
    check("narrowing_never_widens", 150, strat, |((rights, spaces, exp), steps)| {
        let before = w.snapshot();
        let mut chain = vec![issue_parent("alice", &rights, &spaces, exp)];
        for s in &steps {
            let next = apply_step(chain.last().unwrap(), s);
            chain.push(next);
        }
        let answers: Vec<Vec<Response>> = chain.iter().map(|t| probes.iter().map(|(m, p, b)| w.call(m, p, Some(t), b.as_ref())).collect()).collect();
        for (i, pair) in answers.windows(2).enumerate() {
            for (k, (parent, child)) in pair[0].iter().zip(&pair[1]).enumerate() {
                if !refused(child) {
                    passed.fetch_add(1, Ordering::Relaxed);
                    prop_assert!(!refused(parent), "step {i} {:?} widened {} {}: parent {} / child {}", steps[i], probes[k].0, probes[k].1, body(parent), body(child));
                }
            }
            // whoami: the same user, the same authority rights.
            if pair[1][0].status == 200 {
                let (p, c) = (pair[0][0].json_body(), pair[1][0].json_body());
                prop_assert_eq!(&c["user"], &json!("alice"));
                prop_assert_eq!(&c["rights"], &p["rights"]);
                prop_assert_eq!(&c["spaces"], &p["spaces"]);
            }
        }
        prop_assert!(w.snapshot() == before, "a probe changed the store");
        Ok(())
    });
    let n = passed.into_inner();
    eprintln!("narrowing_never_widens: {n} derived-ticket requests let through, each checked against its parent");
    assert!(n > 100, "the generator must make tickets that pass, or the property says nothing ({n})");
}

// ---- 2. bad tickets ----

#[derive(Debug, Clone)]
enum Defect {
    Missing,
    Garbage(String),
    Expired(u64),
    ForeignRoot,
    WrongSpace,
    LacksRight,
    ReadOnly,
    NarrowedElsewhere,
    ShortExpiry(u64),
}

fn defect() -> impl Strategy<Value = Defect> {
    prop_oneof![
        Just(Defect::Missing),
        "[A-Za-z0-9_-]{0,80}".prop_map(Defect::Garbage),
        (1u64..10_000_000).prop_map(Defect::Expired),
        Just(Defect::ForeignRoot),
        Just(Defect::WrongSpace),
        Just(Defect::LacksRight),
        Just(Defect::ReadOnly),
        Just(Defect::NarrowedElsewhere),
        (1u64..100_000).prop_map(Defect::ShortExpiry),
    ]
}

/// Every route with a body that succeeds for a good ticket, and the right it needs (`None`:
/// none — `whoami`).
fn routes(id: &str) -> Vec<(&'static str, String, Option<Value>, Option<&'static str>)> {
    vec![
        ("PUT", format!("/v1/spaces/{SP}"), Some(space_def()), Some("admin")),
        ("POST", format!("/v1/spaces/{SP}/query"), Some(json!({"table": "accounts"})), Some("read")),
        ("POST", format!("/v1/spaces/{SP}/op"), Some(json!({"op": "scribble", "args": {"n": "n1", "set": {"notes/n1": {"memo": "hi"}}}, "id": id})), Some("op")),
        ("POST", format!("/v1/spaces/{SP}/op"), Some(json!({"op": "insert", "args": {"table": "notes", "id": id, "row": {"owner": "admin"}}, "id": id})), Some("op")),
        ("GET", format!("/v1/spaces/{SP}/head"), None, Some("read")),
        ("GET", format!("/v1/spaces/{SP}/log"), None, Some("admin")),
        ("GET", format!("/v1/spaces/{SP}/log?mine=1"), None, Some("read")),
        ("GET", format!("/v1/spaces/{SP}/verify"), None, Some("read")),
        ("GET", "/v1/whoami".into(), None, None),
        ("POST", "/v1/run".into(), Some(json!({"lang": "js", "code": "x"})), Some("read")),
    ]
}

/// The ticket with `d` for a route needing `right`, and the codes it must get — `None` when the
/// defect does not apply to the route (a space-less call does not check the space or the right).
fn bad_ticket(d: &Defect, right: Option<&str>, space_route: bool) -> Option<(Option<String>, &'static [&'static str])> {
    let all = |exp: &str| ticket::issue(key(), "admin", "props", &[SP], &ALL, exp).unwrap();
    const INVALID: &[&str] = &["ticket_invalid"];
    Some(match d {
        Defect::Missing => (None, INVALID),
        Defect::Garbage(s) => (Some(s.clone()), INVALID),
        Defect::Expired(ago) => (Some(all(&ticket::rfc3339(NOW - ago))), &["ticket_expired"]),
        Defect::ForeignRoot => (Some(ticket::issue(foreign_key(), "admin", "props", &[SP, "*"], &ALL, EXPIRES).unwrap()), INVALID),
        Defect::WrongSpace if space_route => (Some(ticket::issue(key(), "admin", "props", &["other:x"], &ALL, EXPIRES).unwrap()), &["wrong_space"]),
        Defect::LacksRight => {
            let right = right?;
            let rest: Vec<&str> = ALL.iter().copied().filter(|r| *r != right).collect();
            (Some(ticket::issue(key(), "admin", "props", &[SP], &rest, EXPIRES).unwrap()), INVALID)
        }
        Defect::ReadOnly if matches!(right, Some("op" | "admin")) => (Some(ticket::attenuate(&all(EXPIRES), &key().public(), true, None).unwrap()), INVALID),
        Defect::NarrowedElsewhere if space_route => {
            let t = Biscuit::from_base64(&all(EXPIRES), key().public()).unwrap();
            (Some(t.append(BlockBuilder::new().code("check if req_space(\"other:x\");").unwrap()).unwrap().to_base64().unwrap()), INVALID)
        }
        Defect::ShortExpiry(ago) => (Some(ticket::attenuate(&all(EXPIRES), &key().public(), false, Some(NOW - ago)).unwrap()), &["ticket_expired"]),
        _ => return None,
    })
}

/// §4, §6 "Denial response — 403 with a machine code": a ticket that is missing, garbage, expired
/// (as issued or as narrowed), signed by another root, for another space, without the route's
/// right, read-only on a write, or narrowed to another space gets `403` with the right code on
/// every route — and the request does nothing: no op cell runs, no code is forwarded, the store
/// is byte for byte the same. The same request with a good ticket goes through (the control).
#[test]
fn bad_tickets_get_nothing() {
    let w = World::new(MemStore::new(), &[("notes".into(), "n1".into(), json!({"owner": "admin"}))]);
    let n = AtomicUsize::new(0);
    check("bad_tickets_get_nothing", 600, (0usize..10, defect()), |(route, d)| {
        let id = w.fresh_id();
        let (m, path, b, right) = routes(&id).swap_remove(route);
        let space_route = path.starts_with("/v1/spaces/");
        let Some((t, codes)) = bad_ticket(&d, right, space_route) else { return Ok(()) };
        n.fetch_add(1, Ordering::Relaxed);
        let before = w.snapshot();
        let (cells, ups) = (w.g.runner.calls.load(Ordering::SeqCst), w.g.upstream.calls.load(Ordering::SeqCst));
        let r = w.call(m, &path, t.as_deref(), b.as_ref());
        prop_assert!(r.status == 403 && codes.contains(&code(&r).as_str()), "{m} {path} with {d:?}: {} {}", r.status, body(&r));
        prop_assert!(w.snapshot() == before, "{m} {path} with {d:?}: the store changed");
        prop_assert_eq!(w.g.runner.calls.load(Ordering::SeqCst), cells, "an op cell ran");
        prop_assert_eq!(w.g.upstream.calls.load(Ordering::SeqCst), ups, "code was forwarded");
        // Control: the good ticket passes this very request.
        let ok = w.call(m, &path, Some(&w.admin()), b.as_ref());
        prop_assert!(ok.status == 200, "control {m} {path}: {} {}", ok.status, body(&ok));
        Ok(())
    });
    eprintln!("bad_tickets_get_nothing: {} (route, defect) pairs that apply", n.into_inner());
}

// ---- 3. row visibility ----

fn where_clause() -> impl Strategy<Value = Option<Value>> {
    prop::option::weighted(
        0.5,
        prop_oneof![
            owner_value().prop_map(|v| json!({"owner": v})),
            owner_value().prop_map(|v| json!({"owner": {"ne": v}})),
            (-5i64..100).prop_map(|n| json!({"balance": {"gt": n}})),
            (0u8..8).prop_map(|i| json!({"memo": marker("accounts", &format!("r{i}"))})),
            Just(json!({"sealed": true})),
            prop::sample::select(&USERS[..]).prop_map(|u| json!({"owner": {"in": [u, "x"]}})),
        ],
    )
}

/// `where` as the docs say (§6): equality (numbers by value), `ne` (a missing field is not
/// equal), `gt` on numbers, `in` a list; a null or missing field matches only `ne`.
fn where_matches(w: &Option<Value>, row: &Value) -> bool {
    let Some(Value::Object(w)) = w else { return true };
    let num_eq = |a: &Value, b: &Value| match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    };
    w.iter().all(|(f, cond)| {
        let got = row.get(f).filter(|v| !v.is_null());
        match (cond.as_object().and_then(|o| o.iter().next()), got) {
            (Some((op, _)), None) => op == "ne",
            (Some((op, v)), Some(g)) => match op.as_str() {
                "ne" => !num_eq(g, v),
                "gt" => matches!((g.as_f64(), v.as_f64()), (Some(a), Some(b)) if a > b),
                "in" => v.as_array().unwrap().iter().any(|x| num_eq(g, x)),
                _ => unreachable!(),
            },
            (None, None) => false,
            (None, Some(g)) => num_eq(g, cond),
        }
    })
}

/// §4 "rows are filtered by Cedar before return": a query returns exactly the rows the read policy
/// lets the caller see that match `where` — never a hidden one, whatever `where` asks — each
/// as stored. And no answer to the caller (query, head, verify, own log, whoami, ops and their
/// errors) carries the content of a row they cannot read.
#[test]
fn rows_visible_only_by_policy() {
    let shown = AtomicUsize::new(0);
    let hidden = AtomicUsize::new(0);
    let strat = (seed_rows(), user(), prop::sample::select(&["accounts", "notes"][..]), where_clause(), prop::collection::vec((0u8..8, 0u8..8, any::<bool>()), 0..4));
    check("rows_visible_only_by_policy", 300, strat, |(rows, u, table, wh, ops)| {
        let w = World::new(MemStore::new(), &rows);
        let mut body = json!({"table": table});
        if let Some(c) = &wh {
            body["where"] = c.clone();
        }
        let r = w.query(u, &body);
        prop_assert_eq!(r.status, 200, "{}", self::body(&r));
        let stored = w.rows();
        let got: BTreeMap<String, Value> = r.json_body()["rows"].as_array().unwrap().iter().map(|v| (v["id"].as_str().unwrap().to_string(), v.clone())).collect();
        let want: BTreeSet<String> = stored
            .iter()
            .filter(|((t, id), row)| t == table && visible(u, t, row) && where_matches(&wh, &with_id(id, row)))
            .map(|((_, id), _)| id.clone())
            .collect();
        prop_assert_eq!(got.keys().cloned().collect::<BTreeSet<_>>(), want, "rows of {} for {}", table, u);
        for (id, v) in &got {
            prop_assert_eq!(v, &with_id(id, &stored[&(table.to_string(), id.clone())]));
        }
        shown.fetch_add(got.len(), Ordering::Relaxed);
        hidden.fetch_add(stored.iter().filter(|((t, _), row)| t == table && !visible(u, t, row)).count(), Ordering::Relaxed);

        // No answer leaks a hidden row's content (its marker).
        let user_t = tk(u, &["read", "op"]);
        let mut probes: Vec<(&str, String, Option<Value>)> = vec![
            ("POST", format!("/v1/spaces/{SP}/query"), Some(json!({"table": "accounts", "where": {"memo": {"ne": "x"}}}))),
            ("POST", format!("/v1/spaces/{SP}/query"), Some(json!({"table": "notes", "order": ["-memo"], "limit": 1000}))),
            ("GET", format!("/v1/spaces/{SP}/head"), None),
            ("GET", format!("/v1/spaces/{SP}/verify"), None),
            ("GET", format!("/v1/spaces/{SP}/log?mine=1"), None),
            ("GET", "/v1/whoami".into(), None),
        ];
        for (i, (a, b, scribble)) in ops.iter().enumerate() {
            let id = format!("p{i}");
            let (from, to) = (format!("r{a}"), format!("r{b}"));
            probes.push(("POST", format!("/v1/spaces/{SP}/op"), Some(if *scribble {
                json!({"op": "scribble", "args": {"n": from, "set": {format!("notes/{from}"): {"seen": true}}}, "id": id})
            } else {
                json!({"op": "move", "args": {"from": from, "to": to, "set": {}}, "id": id})
            })));
            probes.push(("POST", format!("/v1/spaces/{SP}/op"), Some(json!({"op": "update", "args": {"table": "notes", "id": to, "set": {"x": 1}}, "id": format!("u{i}")}))));
        }
        for (m, p, b) in &probes {
            let secrets: Vec<String> = w.rows().iter().filter(|((t, _), row)| !visible(u, t, row)).map(|((t, id), _)| marker(t, id)).collect();
            let r = w.call(m, p, Some(&user_t), b.as_ref());
            let text = self::body(&r);
            for s in &secrets {
                prop_assert!(!text.contains(s.as_str()), "{m} {p} by {u} showed hidden {s}: {text}");
            }
        }
        Ok(())
    });
    eprintln!("rows_visible_only_by_policy: {} rows shown, {} hidden rows withheld", shown.into_inner(), hidden.into_inner());
}

fn with_id(id: &str, row: &Map<String, Value>) -> Value {
    let mut r = row.clone();
    r.insert("id".into(), json!(id));
    Value::Object(r)
}

// ---- 4. writes only what it declared ----

const ADDRS: [&str; 12] = [
    "accounts/alice", "accounts/bob", "accounts/carol", "accounts/zed", "notes/n1", "notes/n2", "notes/n3", "members/alice", "other/x", "bad", "accounts/a/b", "accounts/",
];

/// What a cell might return for `call`: mostly rows and fields it declared, often others
/// (undeclared rows, other fields, bad addresses), sometimes not even an object.
fn set_for(call: &Call) -> BoxedStrategy<Value> {
    let declared: Vec<String> = call.declared().iter().map(|(t, id, _)| format!("{t}/{id}")).collect();
    let addr = prop_oneof![4 => prop::sample::select(declared), 1 => prop::sample::select(&ADDRS[..]).prop_map(String::from)];
    let main = if matches!(call, Call::Move { .. }) { "balance" } else { "memo" };
    let field = prop_oneof![4 => Just(main), 1 => prop::sample::select(&["balance", "owner", "memo", "role", "id"][..])];
    let value = prop_oneof![4 => (0i64..60).prop_map(|n| json!(n)), 1 => (-3i64..0).prop_map(|n| json!(n)), 1 => Just(json!("mallory")), 1 => Just(Value::Null)];
    let fields = prop::collection::btree_map(field, value, 0..3).prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect()));
    prop_oneof![
        12 => prop::collection::btree_map(addr, fields, 0..3).prop_map(|m| Value::Object(m.into_iter().collect())),
        1 => Just(json!([1, 2])),
        1 => Just(json!("nope")),
    ]
    .boxed()
}

/// A caller, an op call (half the time a move out of the caller's own account: the permitted
/// case) and what the cell answers to it.
fn user_call() -> impl Strategy<Value = (&'static str, Call, Value)> {
    (user(), any::<bool>(), custom_call())
        .prop_map(|(u, own, call)| match call {
            Call::Move { to, .. } if own && u != "dave" => (u, Call::Move { from: u, to }),
            c => (u, c),
        })
        .prop_flat_map(|(u, call)| {
            let set = set_for(&call);
            (Just(u), Just(call), set)
        })
}

fn cell_mode() -> impl Strategy<Value = &'static str> {
    prop_oneof![12 => Just("set"), 1 => Just("check"), 1 => Just("fail"), 1 => Just("down"), 1 => Just("shape")]
}

#[derive(Debug, Clone)]
enum Call {
    Move { from: &'static str, to: &'static str },
    Scribble { n: &'static str },
}

fn custom_call() -> impl Strategy<Value = Call> {
    let acct = prop::sample::select(&["alice", "bob", "carol", "zed"][..]);
    prop_oneof![
        (acct.clone(), acct).prop_map(|(from, to)| Call::Move { from, to }),
        prop::sample::select(&["n1", "n2", "n3"][..]).prop_map(|n| Call::Scribble { n }),
    ]
}

/// Rows of every world in 4–6: three funded accounts, two notes.
fn base_rows() -> Vec<(String, String, Value)> {
    let mut v: Vec<(String, String, Value)> = ["alice", "bob", "carol"].iter().map(|u| ("accounts".into(), u.to_string(), json!({"owner": u, "balance": 50}))).collect();
    v.push(("notes".into(), "n1".into(), json!({"owner": "alice", "memo": "a"})));
    v.push(("notes".into(), "n2".into(), json!({"owner": "bob", "memo": "b"})));
    v
}

impl Call {
    fn name(&self) -> &'static str {
        match self {
            Call::Move { .. } => "move",
            Call::Scribble { .. } => "scribble",
        }
    }
    fn args(&self, mode: &str, set: &Value) -> Value {
        match self {
            Call::Move { from, to } => json!({"from": from, "to": to, "cell": mode, "set": set}),
            Call::Scribble { n } => json!({"n": n, "cell": mode, "set": set}),
        }
    }
    /// The op's `writes`, resolved by hand: `(table, id, field or "*")`.
    fn declared(&self) -> Vec<(&'static str, &'static str, &'static str)> {
        match self {
            Call::Move { from, to } => vec![("accounts", from, "balance"), ("accounts", to, "balance")],
            Call::Scribble { n } => vec![("notes", n, "*")],
        }
    }
    fn first_read(&self) -> (&'static str, &'static str) {
        match self {
            Call::Move { from, .. } => ("accounts", from),
            Call::Scribble { n } => ("notes", n),
        }
    }
}

/// §5 "Guardian checks: every set key matches the writes template (address and field)... The cell
/// writes nothing itself": whatever the cell returns, a committed op changed only the rows its
/// `writes` resolve to and only their declared fields, its journal entry says exactly that, and
/// it ran only with its Cedar permit on the first read row. A refused op changed nothing.
#[test]
fn writes_only_what_it_declared() {
    let committed = AtomicUsize::new(0);
    let refused = AtomicUsize::new(0);
    check("writes_only_what_it_declared", 1000, (user_call(), cell_mode()), |((u, call, set), mode)| {
        let w = World::new(MemStore::new(), &base_rows());
        let (before, rows0, head0) = (w.snapshot(), w.rows(), w.head_pos());
        let r = w.op_as(u, call.name(), call.args(mode, &set));
        if r.status != 200 {
            refused.fetch_add(1, Ordering::Relaxed);
            prop_assert!(w.snapshot() == before, "refused ({} {}) but the store changed", r.status, body(&r));
            return Ok(());
        }
        committed.fetch_add(1, Ordering::Relaxed);
        let (ft, fid) = call.first_read();
        prop_assert!(may_op(u, call.name(), rows0.get(&(ft.to_string(), fid.to_string()))), "{u} ran {call:?} without a permit");
        let decl = call.declared();
        let allowed = |t: &str, id: &str, f: &str| decl.iter().any(|(dt, did, df)| *dt == t && *did == id && (*df == "*" || *df == f));
        let rows1 = w.rows();
        let keys: BTreeSet<_> = rows0.keys().chain(rows1.keys()).cloned().collect();
        for k in keys {
            let (a, b) = (rows0.get(&k), rows1.get(&k));
            if a == b {
                continue;
            }
            prop_assert!(decl.iter().any(|(t, id, _)| *t == k.0 && *id == k.1), "row {}/{} changed outside writes: {a:?} → {b:?}", k.0, k.1);
            let empty = Map::new();
            let (a, b) = (a.unwrap_or(&empty), b.unwrap_or(&empty));
            for f in a.keys().chain(b.keys()) {
                prop_assert!(a.get(f) == b.get(f) || allowed(&k.0, &k.1, f), "{}/{}.{f} changed outside writes", k.0, k.1);
            }
        }
        prop_assert_eq!(w.head_pos(), head0 + 1);
        let e = w.g.entry(SP, head0 + 1).unwrap().unwrap();
        for c in &e.diff {
            prop_assert!(!c.is_del(), "a cell deleted {}/{}", c.t, c.id);
            for f in c.set.iter().flat_map(|s| s.keys()) {
                prop_assert!(allowed(&c.t, &c.id, f), "journal: {}/{}.{f} outside writes", c.t, c.id);
            }
            prop_assert!(decl.iter().any(|(t, id, _)| *t == c.t && *id == c.id), "journal: row {}/{} outside writes", c.t, c.id);
        }
        prop_assert!(w.g.meta(SP).unwrap().is_some_and(|m| m.policy == POLICY), "the meta changed");
        Ok(())
    });
    eprintln!("writes_only_what_it_declared: {} committed, {} refused", committed.into_inner(), refused.into_inner());
}

// ---- 5–7. sequences: invariants, idempotency, tampering ----

#[derive(Debug, Clone)]
enum Action {
    Builtin { user: &'static str, kind: &'static str, table: &'static str, id: &'static str, row: Map<String, Value> },
    Custom { user: &'static str, call: Call, mode: &'static str, set: Value },
}

fn action() -> impl Strategy<Value = Action> {
    let builtin = (
        prop::sample::select(&["admin", "admin", "alice", "bob"][..]),
        prop::sample::select(&["insert", "update", "delete"][..]),
        prop::sample::select(&["accounts", "notes", "members"][..]),
        prop::sample::select(&["alice", "bob", "carol", "zed", "n1", "n2"][..]),
        (prop::option::of(owner_value()), prop::option::of(prop_oneof![(-20i64..80).prop_map(|n| json!(n)), Just(json!("x")), Just(Value::Null)])),
        prop::option::of(prop::sample::select(&["member", "auditor", "god"][..])),
    )
        .prop_map(|(user, kind, table, id, (owner, balance), role)| {
            let mut row = Map::new();
            if let Some(o) = owner {
                row.insert("owner".into(), o);
            }
            if let Some(b) = balance {
                row.insert("balance".into(), b);
            }
            if let Some(r) = role {
                row.insert("role".into(), json!(r));
            }
            Action::Builtin { user, kind, table, id, row }
        });
    let custom = (user_call(), cell_mode()).prop_map(|((user, call, set), mode)| Action::Custom { user, call, mode, set });
    prop_oneof![builtin, custom]
}

impl<S: Store> World<S> {
    fn act(&self, a: &Action) -> Response {
        match a {
            Action::Builtin { user, kind, table, id, row } => {
                let args = match *kind {
                    "insert" => json!({"table": table, "id": id, "row": row}),
                    "update" => json!({"table": table, "id": id, "set": row}),
                    _ => json!({"table": table, "id": id}),
                };
                self.op_as(user, kind, args)
            }
            Action::Custom { user, call, mode, set } => self.op_as(user, call.name(), call.args(mode, set)),
        }
    }
}

/// The space's invariants, independently: accounts have an owner and a balance that, if any,
/// is a number ≥ 0; members have a role among the two.
fn invariants_hold(rows: &Rows) -> Result<(), String> {
    for ((t, id), r) in rows {
        let ok = match t.as_str() {
            "accounts" => {
                !matches!(r.get("owner"), None | Some(Value::Null))
                    && match r.get("balance") {
                        None | Some(Value::Null) => true,
                        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x >= 0.0),
                        _ => false,
                    }
            }
            "members" => matches!(r.get("role"), Some(Value::String(s)) if s == "member" || s == "auditor"),
            _ => true,
        };
        if !ok {
            return Err(format!("{t}/{id} = {r:?}"));
        }
    }
    Ok(())
}

/// §2 "Invariants... checked on every touched row after diff; violation → refusal,
/// journal unchanged", §3: under any sequence of builtins and adversarial ops by anyone, every
/// stored row satisfies the space's invariants after every step, the chain verifies and its
/// head is the store's, and a refused step leaves the store — rows, journal, head, retry ids —
/// exactly as it was.
#[test]
fn invariants_hold_and_refusals_change_nothing() {
    let (ok, no) = (AtomicUsize::new(0), AtomicUsize::new(0));
    check("invariants_hold_and_refusals_change_nothing", 256, prop::collection::vec(action(), 1..14), |actions| {
        let w = World::new(MemStore::new(), &base_rows());
        for a in &actions {
            let before = w.snapshot();
            let r = w.act(a);
            if r.status == 200 {
                ok.fetch_add(1, Ordering::Relaxed);
            } else {
                no.fetch_add(1, Ordering::Relaxed);
                prop_assert!(w.snapshot() == before, "{a:?} refused ({} {}) but the store changed", r.status, body(&r));
            }
            let rows = w.rows();
            prop_assert!(invariants_hold(&rows).is_ok(), "after {a:?}: {}", invariants_hold(&rows).unwrap_err());
            prop_assert!(w.verified(), "after {a:?}: verify {:?}", w.g.verify(SP));
        }
        Ok(())
    });
    eprintln!("invariants_hold_and_refusals_change_nothing: {} steps committed, {} refused", ok.into_inner(), no.into_inner());
}

#[derive(Debug, Clone)]
enum Retry {
    /// `(user, id k<n>, which call, amount)`.
    Fresh(&'static str, u8, u8, u8),
    /// The exact request of an earlier step again.
    Again(usize),
    /// An earlier step's id with another call (and maybe another user).
    Reuse(usize, &'static str, u8, u8),
}

/// §2 "Retry: same id + same op/args/by → same response... same id with different args →
/// 409 id_reused": over random sequences reusing a few ids across users and calls, a call whose
/// id already committed answers that commit's `pos` and `hash` (marked as a replay) if it is the
/// same user, op and args, `409 id_reused` otherwise — and in both cases commits nothing.
#[test]
fn retries_are_idempotent() {
    let (replays, reused) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let fresh = (prop::sample::select(&["alice", "bob"][..]), 0u8..5, 0u8..4, 0u8..3);
    let step = prop_oneof![
        3 => fresh.clone().prop_map(|(u, id, which, amount)| Retry::Fresh(u, id, which, amount)),
        2 => any::<usize>().prop_map(Retry::Again),
        1 => (any::<usize>(), fresh).prop_map(|(j, (u, _, which, amount))| Retry::Reuse(j, u, which, amount)),
    ];
    check("retries_are_idempotent", 300, prop::collection::vec(step, 1..14), |steps| {
        let w = World::new(MemStore::new(), &base_rows());
        // id → (user, body, pos, hash) of its commit.
        let mut seen: HashMap<String, (&str, Value, Value, Value)> = HashMap::new();
        let mut done: Vec<(&str, String, Value)> = Vec::new();
        for s in steps {
            let call = |u: &'static str, which: u8, amount: u8| match which {
                0 => json!({"op": "move", "args": {"from": u, "to": "carol", "set": {format!("accounts/{u}"): {"balance": 40 + amount as i64}}}}),
                1 => json!({"op": "scribble", "args": {"n": "n1", "set": {"notes/n1": {"memo": amount}}}}),
                2 => json!({"op": "insert", "args": {"table": "notes", "id": format!("{u}{amount}"), "row": {"owner": u}}}),
                _ => json!({"op": "move", "args": {"from": "carol", "to": u, "set": {}}}), // never permitted
            };
            let (u, id, body) = match s {
                Retry::Again(j) if !done.is_empty() => done[j % done.len()].clone(),
                Retry::Reuse(j, u, which, amount) if !done.is_empty() => (u, done[j % done.len()].1.clone(), call(u, which, amount)),
                Retry::Fresh(u, id, which, amount) => (u, format!("k{id}"), call(u, which, amount)),
                _ => continue,
            };
            done.push((u, id.clone(), body.clone()));
            let mut req = body.clone();
            req["id"] = json!(id);
            let before = w.snapshot();
            let r = w.call("POST", &format!("/v1/spaces/{SP}/op"), Some(&tk(u, &ALL)), Some(&req));
            match seen.get(&id) {
                Some((u0, b0, pos, hash)) if *u0 == u && *b0 == body => {
                    replays.fetch_add(1, Ordering::Relaxed);
                    prop_assert_eq!(r.status, 200, "replay of {}: {}", id, self::body(&r));
                    let v = r.json_body();
                    prop_assert_eq!((&v["pos"], &v["hash"]), (pos, hash));
                    prop_assert_eq!(r.header("x-uno-replay"), Some("1"));
                    prop_assert!(w.snapshot() == before, "a replay committed");
                }
                Some(_) => {
                    reused.fetch_add(1, Ordering::Relaxed);
                    prop_assert_eq!((r.status, code(&r)), (409, "id_reused".to_string()), "{}", self::body(&r));
                    prop_assert!(w.snapshot() == before, "id_reused committed");
                }
                None => {
                    if r.status == 200 {
                        prop_assert_eq!(r.header("x-uno-replay"), None);
                        let v = r.json_body();
                        seen.insert(id, (u, body, v["pos"].clone(), v["hash"].clone()));
                    } else {
                        prop_assert!(w.snapshot() == before, "refused but committed");
                    }
                }
            }
        }
        prop_assert!(w.verified());
        Ok(())
    });
    eprintln!("retries_are_idempotent: {} replays answered from the record, {} reuses refused", replays.into_inner(), reused.into_inner());
}

#[derive(Debug, Clone)]
enum Tamper {
    /// Change a field of entry `i` (mod the journal's length), keeping its stored hash.
    EditEntry(usize),
    /// Change entry `i` and seal it again (its own hash consistent; the next `prev` or the head
    /// no longer is).
    ResealEntry(usize),
    DropEntry(usize),
    EditRow(usize),
    DropRow(usize),
    AddRow,
}

fn tamper() -> impl Strategy<Value = Tamper> {
    prop_oneof![
        any::<usize>().prop_map(Tamper::EditEntry),
        any::<usize>().prop_map(Tamper::ResealEntry),
        any::<usize>().prop_map(Tamper::DropEntry),
        any::<usize>().prop_map(Tamper::EditRow),
        any::<usize>().prop_map(Tamper::DropRow),
        Just(Tamper::AddRow),
    ]
}

/// §2–3 "The journal is the source of truth": after any sequence of commits, `verify` passes; then any single
/// change behind the guardian's back — an entry edited (with or without re-sealing its hash),
/// an entry removed, a row edited, removed or added — makes `verify` fail.
#[test]
fn tampering_is_detected() {
    check("tampering_is_detected", 400, (prop::collection::vec(action(), 0..8), tamper()), |(actions, t)| {
        let w = World::new(MemStore::new(), &base_rows());
        for a in &actions {
            w.act(a);
        }
        prop_assert!(w.verified(), "before tampering: {:?}", w.g.verify(SP));
        let journal = w.g.journal(SP).unwrap();
        let rows: Vec<_> = w.rows().into_iter().collect();
        let s = &w.g.store;
        match t {
            Tamper::EditEntry(i) => {
                let mut e = journal[i % journal.len()].clone();
                e.at += 1;
                s.tamper(&engine::k_entry(SP, e.pos), e.to_canonical().as_bytes());
            }
            Tamper::ResealEntry(i) => {
                let mut e = journal[i % journal.len()].clone();
                e.by = "mallory".into();
                let e = e.sealed();
                s.tamper(&engine::k_entry(SP, e.pos), e.to_canonical().as_bytes());
            }
            Tamper::DropEntry(i) => s.delete(&engine::k_entry(SP, journal[i % journal.len()].pos)).unwrap(),
            Tamper::EditRow(i) => {
                let ((tb, id), mut r) = rows[i % rows.len()].clone();
                r.insert("balance".into(), json!(1_000_000));
                s.tamper(&engine::k_row(SP, &tb, &id), &serde_json::to_vec(&r).unwrap());
            }
            Tamper::DropRow(i) => {
                let ((tb, id), _) = &rows[i % rows.len()];
                s.delete(&engine::k_row(SP, tb, id)).unwrap();
            }
            Tamper::AddRow => s.tamper(&engine::k_row(SP, "accounts", "ghost"), br#"{"owner":"mallory","balance":1}"#),
        }
        let v = w.g.verify(SP);
        prop_assert!(!matches!(&v, Ok(v) if v["ok"] == true), "{t:?} went unnoticed: {v:?}");
        Ok(())
    });
}

// ---- 8. wire and native ----

const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");
const BANK: &str = include_str!("../../../foundation/demo/bank/bank.cedar");

/// Any JSON a row or principal may hold: the values Cedar cannot take (null, floats, integers
/// past i64, `__` keys) included.
fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u64>().prop_map(|n| json!(n)),
        (-1e6f64..1e6).prop_map(|f| json!(f)),
        prop::sample::select(&["alice", "bob", "P1", "P2", "manager", "member", "accounts", "tasks", ""][..]).prop_map(|s| json!(s)),
    ];
    leaf.prop_recursive(2, 8, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            prop::collection::btree_map(prop::sample::select(&["a", "id", "__entity", "type"][..]), inner, 0..3)
                .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())),
        ]
    })
}

fn attrs(keys: &'static [&'static str]) -> impl Strategy<Value = Map<String, Value>> {
    prop::collection::btree_map(prop::sample::select(keys), prop_oneof![3 => prop::sample::select(&["alice", "bob", "P1", "manager", "member", "tasks", "accounts"][..]).prop_map(|s| json!(s)), 1 => prop::collection::vec(prop::sample::select(&["P1", "P2"][..]).prop_map(|s| json!(s)), 0..3).prop_map(Value::Array), 2 => json_value()], 0..5)
        .prop_map(|m| m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// §12 "policy in WASM": the guardian PD asks the policy module through wire messages
/// (`MsgPolicy` ↔ `dispatch`, the module's whole interface); hosts N and S ask it natively; the
/// core filters rows by rules from partial evaluation. For random principals, rows (with values
/// Cedar cannot take), actions, contexts and the demo policies, all of them decide alike —
/// `allow`, `filter_rows`, and the row rules' filter — and tickets verify alike.
#[test]
fn wire_and_native_decide_alike() {
    let native = NativePolicy::new(key().public());
    let far = NativePolicy::new(key().public());
    let wire = MsgPolicy::new(|_: Option<&str>, b: &[u8]| Ok(uno_policy::dispatch(&far, b)));
    let rules_native = RowRules::new(NativePolicy::new(key().public()));
    let rules_wire = RowRules::new(MsgPolicy::new(|_: Option<&str>, b: &[u8]| Ok(uno_policy::dispatch(&far, b))));
    let cached = TicketCache::new(NativePolicy::new(key().public()));
    let allowed = AtomicUsize::new(0);
    let strat = (
        prop::sample::select(&[POLICY, TRACKER, BANK][..]),
        prop::sample::select(&["alice", "bob", "admin", "carol"][..]),
        attrs(&["role", "projects", "name", "id"]),
        prop::sample::select(&["accounts", "tasks", "notes", "members"][..]),
        prop::collection::vec(attrs(&["owner", "project", "assignee", "status", "sealed", "table", "balance"]), 1..5),
        prop::sample::select(&["read", "insert", "update", "delete", "op:move", "op:set_status", "op:transfer", "op:scribble"][..]),
        json_value(),
        (parent_ticket(), prop::collection::vec(derive_step(), 0..3), prop::sample::select(&["read", "op", "admin"][..]), prop::sample::select(&[Some(SP), Some("other:x"), None][..]), -500i64..2_000_000),
    );
    check("wire_and_native_decide_alike", 600, strat, |(text, uid, mut principal, table, rows, action, ctx, ((rights, spaces, exp), steps, op, space, at))| {
        principal.insert("id".into(), json!(uid));
        let ids: Vec<String> = (0..rows.len()).map(|i| format!("{table}-{i}")).collect();
        let refs: Vec<(&str, &Map<String, Value>)> = ids.iter().map(String::as_str).zip(rows.iter()).collect();
        let ctx = json!({"args": ctx});
        let (pn, pw) = (native.compile(SP, text).unwrap(), wire.compile(SP, text).unwrap());
        prop_assert_eq!(&pn, &pw);
        rules_native.compile(SP, text).unwrap();
        rules_wire.compile(SP, text).unwrap();
        for (id, row) in &refs {
            let r = Resource { table, id, row: Some(row) };
            let a = native.allow(SP, &pn, &principal, action, r, &ctx);
            prop_assert_eq!(a, wire.allow(SP, &pw, &principal, action, r, &ctx), "allow {} on {}/{} {:?}", action, table, id, row);
            allowed.fetch_add(a as usize, Ordering::Relaxed);
        }
        let none = Resource { table, id: "missing", row: None };
        prop_assert_eq!(native.allow(SP, &pn, &principal, action, none, &ctx), wire.allow(SP, &pw, &principal, action, none, &ctx));
        let mask = native.filter_rows(SP, &pn, &principal, action, table, &refs);
        prop_assert_eq!(&mask, &wire.filter_rows(SP, &pw, &principal, action, table, &refs));
        prop_assert_eq!(&mask, &rules_native.filter_rows(SP, &pn, &principal, action, table, &refs), "row rules (native) differ");
        prop_assert_eq!(&mask, &rules_wire.filter_rows(SP, &pw, &principal, action, table, &refs), "row rules (wire) differ");
        // Tickets.
        let mut t = issue_parent(uid, &rights, &spaces, exp);
        for s in &steps {
            t = apply_step(&t, s);
        }
        let c = Some(TicketCheck { now_s: (NOW as i64 + at) as u64, operation: op, space });
        let n = native.verify_ticket(&t, c);
        prop_assert_eq!(&n, &wire.verify_ticket(&t, c));
        prop_assert_eq!(&n, &cached.verify_ticket(&t, c));
        prop_assert_eq!(native.verify_ticket(&t, None), wire.verify_ticket(&t, None));
        Ok(())
    });
    eprintln!("wire_and_native_decide_alike: {} allowed row decisions among the cases", allowed.into_inner());
}

// ---- 9. a failing engine ----

/// §12, NO_GOD_MODE «deny by default»: the policy engine is a wasm instance that can trap; the
/// core must then refuse, never grant. With the engine behind the wire failing at random (`p`%
/// of calls), on the same data as a working one: a query shows no row the working engine hides,
/// a ticket error is `503` (never a pass), and an op commits only if the oracle permits it.
#[test]
fn a_failing_engine_never_grants() {
    let (passed, failed) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let req = (user(), 0u8..4, prop::sample::select(&["alice", "bob", "carol", "zed"][..]), prop::sample::select(&["accounts", "notes"][..]));
    check("a_failing_engine_never_grants", 200, (seed_rows(), 5u64..60, any::<u64>(), prop::collection::vec(req, 1..10)), |(rows, p, salt, reqs)| {
        let store = MemStore::new();
        let good = World::new(&store, &rows);
        let far = NativePolicy::new(key().public());
        let n = AtomicU64::new(salt);
        let flaky = MsgPolicy::new(move |_: Option<&str>, b: &[u8]| {
            let x = n.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
            let x = (x ^ (x >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            if (x >> 32) % 100 < p { Err("trap".to_string()) } else { Ok(uno_policy::dispatch(&far, b)) }
        });
        let bad = Guardian::with_policy(&store, Cell::default(), Up::default(), Clk, Config { root: key().public(), public_url: None }, TicketCache::new(RowRules::new(flaky)));
        for (i, (u, kind, acct, table)) in reqs.into_iter().enumerate() {
            let t = tk(u, &ALL);
            let (m, path, body) = match kind {
                0 | 1 => ("POST", format!("/v1/spaces/{SP}/query"), Some(json!({"table": table}))),
                2 => ("POST", format!("/v1/spaces/{SP}/op"), Some(json!({"op": "move", "args": {"from": acct, "to": "alice", "set": {}}, "id": format!("f{i}")}))),
                _ => ("POST", format!("/v1/spaces/{SP}/op"), Some(json!({"op": "insert", "args": {"table": "notes", "id": format!("f{i}"), "row": {"owner": acct}}, "id": format!("f{i}")}))),
            };
            let rows_before = good.rows();
            let r = bad.handle(&request(m, &path, Some(&t), body.as_ref()));
            if r.status == 200 {
                passed.fetch_add(1, Ordering::Relaxed);
            } else {
                failed.fetch_add(1, Ordering::Relaxed);
                prop_assert!([403, 500, 503].contains(&r.status), "{m} {path}: {} {}", r.status, self::body(&r));
            }
            match kind {
                0 | 1 if r.status == 200 => {
                    for v in r.json_body()["rows"].as_array().unwrap() {
                        let id = v["id"].as_str().unwrap();
                        let row = &rows_before[&(table.to_string(), id.to_string())];
                        prop_assert!(visible(u, table, row), "{u} saw hidden {table}/{id} with the engine failing");
                    }
                    let ok = good.query(u, body.as_ref().unwrap());
                    let want: BTreeSet<String> = ok.json_body()["rows"].as_array().unwrap().iter().map(|v| v["id"].as_str().unwrap().to_string()).collect();
                    for v in r.json_body()["rows"].as_array().unwrap() {
                        prop_assert!(want.contains(v["id"].as_str().unwrap()));
                    }
                }
                2 if r.status == 200 => {
                    prop_assert!(may_op(u, "move", rows_before.get(&("accounts".to_string(), acct.to_string()))), "{u} moved from {acct} with the engine failing");
                }
                3 if r.status == 200 => prop_assert!(u == acct, "{u} inserted a note of {acct} with the engine failing"),
                _ => {}
            }
        }
        Ok(())
    });
    eprintln!("a_failing_engine_never_grants: {} answers passed, {} refused while the engine failed", passed.into_inner(), failed.into_inner());
}

// ---- 10. /v1/run ----

/// §6 "Guardian narrows the ticket (read-only, 60 s)": for any caller's ticket (rights, spaces,
/// narrowings), code run by `/v1/run` gets a ticket that is read-only (no `op`, no `admin`
/// anywhere), passes a read only where the caller's passes, as the same user, and is dead 61 s
/// later; a caller without `right("read")` gets `403` and no code runs.
#[test]
fn run_hands_code_a_narrower_ticket() {
    let w = World::new(MemStore::new(), &[]);
    let native = NativePolicy::new(key().public());
    let ran = AtomicUsize::new(0);
    check("run_hands_code_a_narrower_ticket", 300, (parent_ticket(), prop::collection::vec(derive_step(), 0..3)), |((rights, spaces, exp), steps)| {
        let mut t = issue_parent("alice", &rights, &spaces, exp);
        for s in &steps {
            t = apply_step(&t, s);
        }
        let ups = w.g.upstream.calls.load(Ordering::SeqCst);
        let r = w.call("POST", "/v1/run", Some(&t), Some(&json!({"lang": "js", "code": "x"})));
        let can_read = native.verify_ticket(&t, Some(TicketCheck { now_s: NOW, operation: "read", space: None })).is_ok_and(|x| x.has_right("read"));
        if !can_read {
            prop_assert_eq!(r.status, 403, "/v1/run for a ticket that cannot read: {}", body(&r));
            prop_assert_eq!(w.g.upstream.calls.load(Ordering::SeqCst), ups, "code ran on a refused call");
            return Ok(());
        }
        prop_assert_eq!(r.status, 200, "a reader was refused: {}", body(&r));
        ran.fetch_add(1, Ordering::Relaxed);
        let given = w.g.upstream.tickets.lock().unwrap().last().cloned().unwrap();
        for space in [Some(SP), Some("other:x"), Some("z:z"), None] {
            for op in ["op", "admin"] {
                let c = Some(TicketCheck { now_s: NOW, operation: op, space });
                prop_assert!(native.verify_ticket(&given, c).is_err(), "the code's ticket passes {op} on {space:?}");
            }
            let read = |tk: &str, now| native.verify_ticket(tk, Some(TicketCheck { now_s: now, operation: "read", space }));
            if let Ok(g) = read(&given, NOW) {
                prop_assert!(read(&t, NOW).is_ok(), "the code's ticket reads {space:?}, the caller's does not");
                prop_assert_eq!(g.user, "alice");
            }
            prop_assert!(read(&given, NOW + 61).is_err(), "the code's ticket outlives 60 s on {space:?}");
        }
        Ok(())
    });
    eprintln!("run_hands_code_a_narrower_ticket: code ran for {} tickets", ran.into_inner());
}

// ---- 11. the journal's batch encoding ----

fn write_strategy() -> impl Strategy<Value = Write> {
    prop_oneof![
        (".{0,12}", prop::collection::vec(any::<u8>(), 0..24)).prop_map(|(key, value)| Write::Put { key, value }),
        ".{0,12}".prop_map(|key| Write::Delete { key }),
    ]
}

/// §13.4: a commit is one record of the journal; a restart applies what `decode` reads back. For
/// random batches (any UTF-8 keys, any bytes, any position, with or without an entry) the decoded
/// writes are exactly entry · writes · head, in order. And `decode` on mutated records and noise
/// never panics; whatever it accepts (with the written flags byte) re-encodes to the same bytes
/// — one record, one meaning.
#[test]
fn batch_encoding_round_trips() {
    let batch = (
        "[a-z0-9_:-]{0,20}",
        any::<u64>(),
        prop::option::of((".{0,12}", prop::collection::vec(any::<u8>(), 0..24))),
        prop::collection::vec(write_strategy(), 0..6),
        (".{0,12}", any::<u64>(), prop::collection::vec(any::<u8>(), 0..24)),
    )
        .prop_map(|(space, pos, entry, writes, head)| Batch { space, pos, entry, writes, head });
    let edits = prop::collection::vec((any::<usize>(), any::<u8>(), 0u8..3), 0..4);
    check("batch_encoding_round_trips", 20000, (batch, edits, prop::collection::vec(any::<u8>(), 0..64)), |(b, edits, noise)| {
        let bytes = uno_guardian::batch::encode(&b);
        let d = uno_guardian::batch::decode(&bytes).map_err(|e| TestCaseError::fail(format!("{e}")))?;
        let mut want = Vec::new();
        if let Some((k, v)) = &b.entry {
            want.push(Write::Put { key: k.clone(), value: v.clone() });
        }
        want.extend(b.writes.iter().cloned());
        want.push(Write::Put { key: b.head.0.clone(), value: b.head.2.clone() });
        prop_assert_eq!((&d.space, d.pos, &d.writes), (&b.space, b.pos, &want));
        // Mutations and noise: no panic; an accepted record has one encoding.
        let mut m = bytes.clone();
        for (at, x, kind) in edits {
            if m.is_empty() {
                break;
            }
            let at = at % m.len();
            match kind {
                0 => m[at] = x,
                1 => {
                    m.remove(at);
                }
                _ => m.insert(at, x),
            }
        }
        for input in [m, noise] {
            if let Ok(d) = uno_guardian::batch::decode(&input) {
                if input.get(5) == Some(&0) {
                    prop_assert!(uno_guardian::batch::encode_writes(&d.space, d.pos, &d.writes) == input, "two encodings of one batch");
                }
            }
        }
        Ok(())
    });
}
