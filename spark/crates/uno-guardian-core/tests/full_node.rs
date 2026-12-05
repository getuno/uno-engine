// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A node at its data ceiling (docs/M6_LITE.md «Deletes on a full node», run 103): writes that
//! grow the data are refused (`507 storage_full`), and an app can always delete to make room —
//! even a small key of a space with little history, whose delete adds more bookkeeping (its
//! journal entry, its retry id) than the key it removes. The delete goes in, the view shrinks as
//! the ceiling counts it, and after a few deletes a write goes in again.

use serde_json::{Map, Value, json};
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

/// The node's configuration of run 103 (a 256 MiB guardian: history budget 1/8, KV window 16), and
/// the one without a budget (windows in entries only).
fn configs() -> [(&'static str, Config); 2] {
    [("256 MiB node, budget 1/8", Config::for_node(256 << 20, 100 << 20)), ("no budget", Config::default())]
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

const LIM: KvLimits = KvLimits { bytes: 1 << 40, value_max: 64 << 10, namespaces: 10, local: false };

fn put(g: &G, account: u64, key: &str, value: &[u8], id: &str) -> Result<u64, uno_guardian_core::api::ApiError> {
    g.kv_write(account, "default", key, KvWrite::Put { value, ttl: None, if_version: None }, id, "app", &LIM).map(|w| w.version)
}

fn del(g: &G, account: u64, key: &str, id: &str) -> Result<(), uno_guardian_core::api::ApiError> {
    g.kv_write(account, "default", key, KvWrite::Delete, id, "app", &LIM).map(|_| ())
}

/// The view's heap as the ceiling counts it.
fn heap(g: &G) -> u64 {
    g.store.fill().unwrap().now.heap(false)
}

/// Account 7 (the app of run 103: a few small keys, a short history) and account 8 (the rest of
/// the node, large values); then the ceiling set where the view is now: the node is full.
fn full_node(cfg: Config) -> G {
    let mut g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed, Open, cfg);
    g.kv_create_ns(7, "default", "app", &LIM).unwrap();
    for (i, k) in ["edge", "gw", "b1", "b2", "ttl"].iter().enumerate() {
        put(&g, 7, k, b"from the edge", &format!("w-{i}")).unwrap();
    }
    g.kv_create_ns(8, "default", "app", &LIM).unwrap();
    for i in 0..40 {
        put(&g, 8, &format!("big-{i}"), &vec![b'v'; 32 << 10], "").unwrap();
    }
    let now = g.store.fill().unwrap().now;
    g.store.set_limits(Limits { heap: now.heap(false), seed_copy: false, snapshot: now.snapshot() });
    g
}

#[test]
fn a_small_delete_on_a_full_node_goes_in_and_frees_room() {
    for (name, cfg) in configs() {
        let g = full_node(cfg);
        let e = put(&g, 7, "n", b"1", "incr-1").unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (507, "storage_full"), "{name}: the node is full: a write that grows the data is refused");
        // run 103: `delete from the edge` → limit. The key is ~100 B as the ceiling counts it; its
        // delete adds a journal entry and a retry id of ~1 KB.
        let mut before = heap(&g);
        for (i, k) in ["edge", "gw", "b1"].iter().enumerate() {
            del(&g, 7, k, &format!("del-{i}")).unwrap_or_else(|e| panic!("{name}: delete {k} on a full node: {} {} {}", e.status, e.code, e.message));
            assert_eq!(g.kv_get(7, "default", k).unwrap(), None, "{name}: {k} is gone");
            let after = heap(&g);
            eprintln!("{name}: delete {k}: {before} → {after} ({} B freed)", before as i64 - after as i64);
            assert!(after < before, "{name}: delete {k}: the view shrinks as the ceiling counts it ({before} → {after})");
            before = after;
        }
        // the space's oldest history paid for it: moved out though under its window of entries
        assert!(g.base("kv:7").unwrap().pos > 0, "{name}: kv:7's oldest entries moved out");
        // a retried delete (its id) is still recognised: nothing more is written
        let h = heap(&g);
        del(&g, 7, "b1", "del-2").unwrap();
        assert_eq!(heap(&g), h, "{name}: a retried delete writes nothing");
        // the last two small keys too; then room again for a small write (~1.3 KB with its entry
        // and retry id), a large one still refused
        for (i, k) in ["b2", "ttl"].iter().enumerate() {
            del(&g, 7, k, &format!("del-{}", i + 3)).unwrap();
            assert!(heap(&g) < before, "{name}: delete {k}");
            before = heap(&g);
        }
        put(&g, 7, "n", b"1", "incr-1").unwrap_or_else(|e| panic!("{name}: a small write after the deletes: {} {}", e.status, e.message));
        assert_eq!(g.kv_get(7, "default", "n").unwrap().unwrap().value, b"1");
        assert_eq!(put(&g, 7, "big", &vec![b'x'; 32 << 10], "").unwrap_err().status, 507, "{name}");
        // the large values' account frees its data the same way, and much more of it
        let h = heap(&g);
        for i in 0..4 {
            del(&g, 8, &format!("big-{i}"), &format!("d8-{i}")).unwrap();
        }
        assert!(heap(&g) + 4 * (31 << 10) <= h, "{name}: 4 × 32 KiB freed, less the deletes' entries: {h} → {}", heap(&g));
        put(&g, 8, "big-new", &vec![b'w'; 32 << 10], "").unwrap();
    }
}

/// Run 103's young space: deletes until its every key is gone, each one shrinking the view —
/// down to a space with only its newest entry left.
#[test]
fn every_key_of_a_young_space_can_go_on_a_full_node() {
    for (name, cfg) in configs() {
        let g = full_node(cfg);
        let mut before = heap(&g);
        for (i, k) in ["edge", "gw", "b1", "b2", "ttl"].iter().enumerate() {
            del(&g, 7, k, &format!("del-{i}")).unwrap_or_else(|e| panic!("{name}: delete {k}: {} {}", e.status, e.message));
            let after = heap(&g);
            assert!(after <= before, "{name}: delete {k}: {before} → {after}");
            before = after;
        }
        let (keys, _) = g.kv_list(7, "default", "", None, 100).unwrap();
        assert!(keys.is_empty(), "{name}: {keys:?}");
        assert!(g.verify("kv:7").unwrap()["ok"] != json!(false), "{name}: the journal held still verifies");
    }
}

/// A row of a space (the builtin `delete`) the same way.
#[test]
fn a_row_delete_on_a_full_node_goes_in() {
    for (name, cfg) in configs() {
        let mut g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed, Open, cfg);
        let def = json!({"policy": "permit(principal, action, resource);", "tables": {"notes": {}}});
        assert_eq!(g.handle(&req("PUT", "/v1/spaces/shop:main", &def)).status, 200);
        let op = |g: &G, body: Value| g.handle(&req("POST", "/v1/spaces/shop:main/op", &body));
        for i in 0..3 {
            let r = op(&g, json!({"op": "insert", "args": {"table": "notes", "id": format!("n-{i}"), "row": {"text": "short"}}, "id": format!("i-{i}")}));
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        }
        let now = g.store.fill().unwrap().now;
        g.store.set_limits(Limits { heap: now.heap(false), seed_copy: false, snapshot: now.snapshot() });
        let r = op(&g, json!({"op": "insert", "args": {"table": "notes", "id": "n-9", "row": {"text": "short"}}, "id": "i-9"}));
        assert_eq!(r.status, 507, "{name}: {}", String::from_utf8_lossy(&r.body));
        let h = heap(&g);
        let r = op(&g, json!({"op": "delete", "args": {"table": "notes", "id": "n-0"}, "id": "d-0"}));
        assert_eq!(r.status, 200, "{name}: {}", String::from_utf8_lossy(&r.body));
        assert!(heap(&g) < h, "{name}: the row's delete shrinks the view");
    }
}

/// Why run 103's delete was refused: on a node with room, the same delete grows the view — its
/// journal entry and retry id take more than the small key gave back.
#[test]
fn a_small_delete_by_itself_grows_the_view() {
    let g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed, Open, Config::default());
    g.kv_create_ns(7, "default", "app", &LIM).unwrap();
    put(&g, 7, "edge", b"from the edge", "w-0").unwrap();
    let h = heap(&g);
    del(&g, 7, "edge", "del-0").unwrap();
    let grew = heap(&g) as i64 - h as i64;
    eprintln!("a small KV delete with a retry id, nothing to trim: the view +{grew} B");
    assert!(grew > 0, "{grew}");
}

/// A space that keeps all its history (`Config::history` 0: nothing to move out) pays for its
/// deletes from the room above the ceiling, 1/64 of it, and no further: the view never goes past
/// it, and once it is taken a delete there is refused like a write.
#[test]
fn with_nothing_to_move_out_a_delete_takes_the_room_above_the_ceiling_and_no_more() {
    let cfg = Config { history: 0, ..Config::default() };
    let mut g = Guardian::new(MemStore::with_sink_empty(MemSink::new()), NoRun, NoRun, Fixed, Open, cfg);
    let def = json!({"policy": "permit(principal, action, resource);", "tables": {"notes": {}}});
    assert_eq!(g.handle(&req("PUT", "/v1/spaces/shop:main", &def)).status, 200);
    let op = |g: &G, body: Value| g.handle(&req("POST", "/v1/spaces/shop:main/op", &body));
    for i in 0..200 {
        let r = op(&g, json!({"op": "insert", "args": {"table": "notes", "id": format!("n-{i}"), "row": {"text": "x".repeat(1000)}}, "id": format!("b-{i}")}));
        assert_eq!(r.status, 200);
    }
    for i in 0..200 {
        let r = op(&g, json!({"op": "insert", "args": {"table": "notes", "id": format!("s-{i}"), "row": {"t": "s"}}, "id": format!("i-{i}")}));
        assert_eq!(r.status, 200);
    }
    let now = g.store.fill().unwrap().now;
    let ceiling = now.heap(false);
    g.store.set_limits(Limits { heap: ceiling, seed_copy: false, snapshot: 0 });
    let room = g.store.limits().room_to_free().heap;
    assert_eq!(room, ceiling + ceiling / FREE_ROOM);
    let (mut ok, mut refused) = (0, 0);
    for i in 0..200 {
        let r = op(&g, json!({"op": "delete", "args": {"table": "notes", "id": format!("s-{i}")}, "id": format!("d-{i}")}));
        match r.status {
            200 => ok += 1,
            507 => refused += 1,
            s => panic!("{s}"),
        }
        assert!(heap(&g) <= room, "never past the room above the ceiling");
    }
    eprintln!("ceiling {ceiling} B, room above it {} B: {ok} small deletes went in, then {refused} refused", room - ceiling);
    assert!(ok >= 1 && refused > 0, "{ok} {refused}");
    // a large row frees more than its delete adds: it goes in, room or not
    let r = op(&g, json!({"op": "delete", "args": {"table": "notes", "id": "n-0"}, "id": "d-n0"}));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}
