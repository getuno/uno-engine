// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy module in the guardian PD's host (`uno_guardian_link::wasm`), on Linux the way the
//! PD runs it: the AOT artifact copied into an `rx` mapping and used in place
//! (`Module::deserialize_raw`), the six WASI imports from a [`Platform`], one instance per space.
//! Needs the module: `cargo rustc -p uno-policy --release --target wasm32-wasip1 --features
//! module,predicates --crate-type cdylib` (`UNO_POLICY_WASM` or the target dir).

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use uno_guardian_core::policy::{Policy, Resource, TicketCheck, TicketError};
use uno_guardian_core::{Config, Guardian, MemStore, Request, TicketCache};
use uno_guardian_link::wasm::{Host, Options, Platform, check_artifact};
use uno_guardian_link::{NoRunner, NodePolicy, Service, VouchPolicy};
use uno_policy::biscuit_auth::KeyPair;
use uno_policy::{NativePolicy, ticket};
use uno_policy_host::{default_wasm_path, precompile_for};

const NOW: u64 = 1_792_000_000;
const EXP: &str = "2026-10-31T00:00:00Z";
const TRACKER: &str = include_str!("../../../foundation/demo/tracker/tracker.cedar");

fn wasm() -> Vec<u8> {
    let p = default_wasm_path();
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e} — build it: cargo rustc -p uno-policy --release --target wasm32-wasip1 --features module,predicates --crate-type cdylib", p.display()))
}

/// The artifact for this host, in an executable mapping for the program's life — the PD's
/// `.rodata`, made by hand. A fresh mapping per host: Wasmtime registers a module's code by its
/// address and two live engines over one copy would clash (the PD has one engine, one module).
fn premapped() -> &'static [u8] {
    use std::sync::OnceLock;
    static ART: OnceLock<Vec<u8>> = OnceLock::new();
    let cwasm = ART.get_or_init(|| precompile_for(None, &wasm()).unwrap());
    let len = (cwasm.len() + 4095) & !4095;
    // SAFETY: an anonymous private mapping, filled, then made read+execute; never unmapped.
    unsafe {
        let p = libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
        assert_ne!(p, libc::MAP_FAILED);
        std::ptr::copy_nonoverlapping(cwasm.as_ptr(), p as *mut u8, cwasm.len());
        assert_eq!(libc::mprotect(p, len, libc::PROT_READ | libc::PROT_EXEC), 0);
        std::slice::from_raw_parts(p as *const u8, cwasm.len())
    }
}

struct Linux {
    start: Instant,
    broken_random: bool,
}

impl Platform for Linux {
    fn random(&self, out: &mut [u8]) -> bool {
        if self.broken_random {
            return false;
        }
        // SAFETY: a buffer of ours.
        unsafe { libc::getrandom(out.as_mut_ptr() as *mut libc::c_void, out.len(), 0) == out.len() as isize }
    }
    fn unix_ns(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
    }
    fn mono_ns(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }
    fn print(&self, s: &str) {
        eprintln!("{s}");
    }
}

fn linux() -> Linux {
    Linux { start: Instant::now(), broken_random: false }
}

fn host(key: &KeyPair, opts: Options) -> Arc<Host<Linux>> {
    // SAFETY: the artifact above, in an rx mapping for the program's life.
    unsafe { Host::from_premapped(premapped(), &key.public().to_bytes_hex(), opts, linux()) }.unwrap()
}

fn m(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn the_module_runs_in_place_and_answers_like_the_native_policy() {
    let k = KeyPair::new();
    let h = host(&k, Options::default());
    let node = NodePolicy::new(h.policy(), VouchPolicy::new([0x5a; 32]));
    let native = NativePolicy::new(k.public());
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read", "op"], EXP).unwrap();
    let chk = |op, space| Some(TicketCheck { now_s: NOW, operation: op, space });
    assert_eq!(node.verify_ticket(&t, chk("read", Some("tracker:acme"))).unwrap(), native.verify_ticket(&t, chk("read", Some("tracker:acme"))).unwrap());
    assert_eq!(node.verify_ticket(&t, chk("read", Some("bank:main"))).unwrap_err(), TicketError::WrongSpace);
    assert_eq!(node.verify_ticket(&t, Some(TicketCheck { now_s: NOW + 40 * 86400, operation: "read", space: None })).unwrap_err(), TicketError::Expired);
    // Attenuation signs with a fresh key: `random_get` from the platform.
    let ro = node.attenuate(&t, true, Some(NOW + 60)).unwrap();
    assert_eq!(native.verify_ticket(&ro, chk("op", Some("tracker:acme"))).unwrap_err().code(), "ticket_invalid");
    // Cedar: compiled once per space, the decisions the native engine makes.
    let id = node.compile("tracker:acme", TRACKER).unwrap();
    assert!(node.compile("tracker:acme", "permit(principal, action, resource) when {").is_err());
    let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
    let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
    let t3 = m(json!({"project": "P2", "assignee": "alice", "status": "todo"}));
    assert!(node.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({"args": {}})));
    assert!(!node.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-3", row: Some(&t3) }, &json!({"args": {}})));
    assert_eq!(node.filter_rows("tracker:acme", &id, &bob, "read", "tasks", &[("T-1", &t1), ("T-3", &t3)]), vec![true, false]);
    native.compile("tracker:acme", TRACKER).unwrap();
    assert_eq!(node.row_rule("tracker:acme", &id, &bob, "read").unwrap(), native.row_rule("tracker:acme", &id, &bob, "read").unwrap());
    // The guardian's own vouch tickets never reach the module.
    let v = node.vouch.ticket(7, "shop", "shop:main", "read", NOW + 300);
    assert_eq!(node.verify_ticket(&v, chk("read", Some("shop:main"))).unwrap().user, "fn:7:shop");
    assert!(matches!(node.verify_ticket(&v, chk("op", Some("shop:main"))).unwrap_err(), TicketError::Denied(_)));
    assert!(node.attenuate(&v, true, None).is_err());
    // What one instance costs the PD's heap.
    let (made, traps) = h.counts();
    assert_eq!((made, traps), (2, 0), "the tickets' instance and tracker:acme's");
    let (tk, sp) = (h.memory_bytes(None).unwrap(), h.memory_bytes(Some("tracker:acme")).unwrap());
    eprintln!("memory: tickets' instance {} KiB, a space's after compile+decisions {} KiB", tk >> 10, sp >> 10);
    assert!(sp <= Options::default().max_memory, "a space's instance must fit the PD default ({} B)", Options::default().max_memory);
}

#[test]
fn a_trapped_instance_is_alone_and_comes_back() {
    let k = KeyPair::new();
    // Tiny memory (the module's own minimum is 25 pages, 1.6 MiB): a big page of rows cannot be
    // read in, the module aborts — a trap.
    let h = host(&k, Options { max_spaces: 4, max_memory: 2 << 20, ..Options::default() });
    let p = h.policy();
    let id = p.compile("tracker:acme", TRACKER).unwrap();
    let id2 = p.compile("tracker:beta", TRACKER).unwrap();
    let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"]}));
    let row = m(json!({"project": "P1", "assignee": "bob", "status": "todo", "note": "x".repeat(4096)}));
    let rows: Vec<(&str, &Map<String, Value>)> = (0..2000).map(|_| ("T", &row)).collect();
    let before = h.counts();
    let denied = p.filter_rows("tracker:acme", &id, &bob, "read", "tasks", &rows);
    assert!(denied.iter().all(|d| !d), "a trap denies (fails closed)");
    let after = h.counts();
    assert_eq!(after.1, before.1 + 1, "one trap");
    // The other space's instance is untouched; the trapped one is made again on the next call and
    // recompiles its policy on demand (MsgPolicy's unknown_policy → compile).
    assert!(h.memory_bytes(Some("tracker:beta")).is_some());
    let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
    assert!(p.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({"args": {}})));
    assert!(p.allow("tracker:beta", &id2, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({"args": {}})));
    assert_eq!(h.counts().0, after.0 + 1, "one instance made again");
    // LRU: a fifth space evicts the oldest.
    for s in ["a:1", "a:2", "a:3"] {
        p.compile(s, TRACKER).unwrap();
    }
    assert_eq!(h.live_spaces(), 4);
    assert!(h.memory_bytes(Some("tracker:acme")).is_none(), "the least recently used went");
    // Fuel (the engine's condition): a call that runs past its budget traps like any other — the
    // node's data service never hangs on a module stuck in a loop. A budget enough to make an
    // instance (the start) but not to compile a policy: the call traps, the instance is dropped,
    // the host is still there. A sane budget has room to spare.
    let most = h.fuel_max();
    assert!(most > 0 && most < Options::DEFAULT_FUEL / 10, "the most one call used: {most} of {}", Options::DEFAULT_FUEL);
    eprintln!("fuel: the most one call used {most} of {}", Options::DEFAULT_FUEL);
    let starved = host(&k, Options { fuel: most / 4, ..Options::default() });
    let sp = starved.policy();
    let err = sp.compile("tracker:acme", TRACKER).unwrap_err().to_string();
    assert!(err.contains("fuel"), "{err}");
    assert!(!sp.allow("tracker:acme", &id, &bob, "op:set_status", Resource { table: "tasks", id: "T-1", row: Some(&t1) }, &json!({"args": {}})));
    assert!(starved.counts().1 >= 1, "out of fuel is a trap");
}

#[test]
fn a_bad_root_a_bad_artifact_or_no_randomness_is_said_at_the_right_time() {
    let k = KeyPair::new();
    // SAFETY (all): the artifact in its rx mapping, or bytes Wasmtime refuses before running any.
    assert!(unsafe { Host::from_premapped(premapped(), "not-a-key", Options::default(), linux()) }.unwrap_err().contains("root key"));
    let garbage: &'static [u8] = Box::leak(vec![0x7fu8; 4096].into_boxed_slice());
    assert!(unsafe { Host::from_premapped(garbage, &k.public().to_bytes_hex(), Options::default(), linux()) }.unwrap_err().starts_with("deserialize"));
    assert!(check_artifact(garbage).is_err());
    // No randomness (RDRAND dead): the module's std cannot even seed a hash map — every call traps
    // (the panic lands on the console, marked) and is `Unavailable` (503), never a wrong answer.
    let h = unsafe { Host::from_premapped(premapped(), &k.public().to_bytes_hex(), Options::default(), Linux { start: Instant::now(), broken_random: true }) }.unwrap();
    let p = h.policy();
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read"], EXP).unwrap();
    assert!(matches!(p.verify_ticket(&t, None).unwrap_err(), TicketError::Unavailable(_)));
    assert_eq!(h.counts().1, 1);
}

#[test]
fn the_pd_artifact_passes_the_float_abi_check() {
    let cwasm = precompile_for(Some("x86_64-unknown-none"), &wasm()).unwrap();
    check_artifact(&cwasm).unwrap();
    eprintln!("x86_64-unknown-none artifact: {} KiB", cwasm.len() >> 10);
}

// ---- the service with the module: a user's ticket is used for a vouched call ----

struct Fixed;
impl uno_guardian_core::Clock for Fixed {
    fn now_ms(&self) -> u64 {
        NOW * 1000
    }
}

fn vouched(ticket: Option<&str>) -> Vec<(String, String)> {
    let mut h = vec![("x-uno-account".to_string(), "7".to_string()), ("x-uno-app".to_string(), "tracker".to_string()), ("x-uno-invocation".to_string(), "inv-1".to_string()), ("x-uno-ceiling".to_string(), "read:tracker:acme".to_string())];
    if let Some(t) = ticket {
        h.push(("x-uno-ticket".to_string(), t.to_string()));
    }
    h
}

fn head(headers: Vec<(String, String)>) -> Request {
    Request { method: "GET".into(), path: "/internal/space/tracker:acme/head".into(), query: String::new(), headers, body: Vec::new() }
}

#[test]
fn a_vouched_call_runs_under_the_users_ticket_when_the_module_is_there() {
    let k = KeyPair::new();
    let h = host(&k, Options::default());
    let key = VouchPolicy::new([0x5a; 32]);
    let svc = Service::with_user_tickets(Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, TicketCache::new(NodePolicy::new(h.policy(), key)), Config::default()), key);
    // No ticket: the vouch (the ceiling). The space does not exist: 404, so the ticket passed.
    assert_eq!(svc.handle(&head(vouched(None))).status, 404);
    // The user's ticket for the space: used — 404 again, not 403.
    let t = ticket::issue(&k, "bob", "tracker", &["tracker:acme"], &["read"], EXP).unwrap();
    assert_eq!(svc.handle(&head(vouched(Some(&t)))).status, 404);
    // A user's ticket for another space: refused as host N refuses it.
    let other = ticket::issue(&k, "bob", "tracker", &["bank:main"], &["read"], EXP).unwrap();
    let r = svc.handle(&head(vouched(Some(&other))));
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    // Not a Biscuit at all (an app's own token): a service call, as host N's `is_biscuit`.
    assert_eq!(svc.handle(&head(vouched(Some("eyJhbGciOi.app-jwt.sig")))).status, 404);
    // Without the module, a user's ticket is refused outright.
    let plain = Service::new(Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, key, Config::default()), key);
    assert_eq!(plain.handle(&head(vouched(Some(&t)))).status, 403);
    assert_eq!(plain.handle(&head(vouched(None))).status, 404);
}
