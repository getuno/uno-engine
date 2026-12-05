// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The demo spaces through a real guardian with JS ops and `/v1/run` in-process.
use super::*;
use serde_json::json;
use uno_guardian::{Config, Guardian, MemStore, Request, Response, SystemClock, ticket};

const EXPIRES: &str = "2099-01-01T00:00:00Z";
const KEY: &str = "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f";
const BASE: &str = "https://fnd.example";

type G = Guardian<MemStore, JsOps, JsUpstream, SystemClock>;

fn config() -> Config {
    Config { root: ticket::parse_private_key(KEY).unwrap().public(), public_url: Some(BASE.into()) }
}

fn guardian() -> G {
    Guardian::new(MemStore::new(), JsOps::default(), JsUpstream::default(), SystemClock, config())
}

fn tk(user: &str, app: &str, space: &str, rights: &[&str]) -> String {
    ticket::issue(&ticket::parse_private_key(KEY).unwrap(), user, app, &[space], rights, EXPIRES).unwrap()
}

fn call(g: &G, method: &str, path: &str, t: &str, body: Value) -> Response {
    g.handle(&Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("content-type".into(), "application/json".into()), ("authorization".into(), format!("Bearer {t}"))],
        body: serde_json::to_vec(&body).unwrap(),
    })
}

fn body(r: &Response) -> Value {
    serde_json::from_slice(&r.body).unwrap_or_else(|_| json!(String::from_utf8_lossy(&r.body)))
}

/// As foundation/demo/assemble.py: `policy` from the .cedar file, the op's `code` from its .js.
fn assemble(json_text: &str, policy: &str, op: &str, code: &str) -> Value {
    let mut v: Value = serde_json::from_str(json_text).unwrap();
    v["policy"] = json!(policy);
    v["ops"][op]["code"] = json!(code);
    v
}

fn setup(g: &G, space: &str, def: Value, seed: &str) {
    let admin = tk("admin", space.split(':').next().unwrap(), space, &["read", "op", "admin"]);
    let r = call(g, "PUT", &format!("/v1/spaces/{space}"), &admin, def);
    assert_eq!(r.status, 200, "{}", body(&r));
    for s in serde_json::from_str::<Vec<Value>>(seed).unwrap() {
        let r = call(g, "POST", &format!("/v1/spaces/{space}/op"), &admin, s);
        assert_eq!(r.status, 200, "{}", body(&r));
    }
}

fn bank() -> G {
    let g = guardian();
    let def = assemble(
        include_str!("../../../foundation/demo/bank/bank.json"),
        include_str!("../../../foundation/demo/bank/bank.cedar"),
        "transfer",
        include_str!("../../../foundation/demo/bank/transfer.js"),
    );
    setup(&g, "bank:main", def, include_str!("../../../foundation/demo/bank/seed.json"));
    g
}

fn tracker() -> G {
    let g = guardian();
    let def = assemble(
        include_str!("../../../foundation/demo/tracker/tracker.json"),
        include_str!("../../../foundation/demo/tracker/tracker.cedar"),
        "set_status",
        include_str!("../../../foundation/demo/tracker/set_status.js"),
    );
    setup(&g, "tracker:acme", def, include_str!("../../../foundation/demo/tracker/seed.json"));
    g
}

fn balances(g: &G, t: &str) -> Vec<(String, i64)> {
    let r = call(g, "POST", "/v1/spaces/bank:main/query", t, json!({"table": "accounts"}));
    let mut v: Vec<(String, i64)> = body(&r)["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["owner"].as_str().unwrap().to_string(), x["balance"].as_i64().unwrap()))
        .collect();
    v.sort();
    v
}

#[test]
fn transfer_runs_in_js_and_invariants_hold() {
    let g = bank();
    let alice = tk("alice", "bank", "bank:main", &["read", "op"]);
    let t = Instant::now();
    let r = call(&g, "POST", "/v1/spaces/bank:main/op", &alice, json!({"op": "transfer", "id": "t1", "args": {"from": "alice", "to": "bob", "amount": 30}}));
    eprintln!("transfer via boa: {} µs", t.elapsed().as_micros());
    assert_eq!(r.status, 200, "{}", body(&r));
    let bob = tk("bob", "bank", "bank:main", &["read", "op"]);
    let both = |g: &G| [balances(g, &alice), balances(g, &bob)].concat();
    assert_eq!(both(&g), vec![("alice".into(), 9970), ("bob".into(), 5030)]);
    // overdraft: apply runs, the invariant refuses
    let r = call(&g, "POST", "/v1/spaces/bank:main/op", &alice, json!({"op": "transfer", "id": "t2", "args": {"from": "alice", "to": "bob", "amount": 100000}}));
    assert!(r.status >= 400, "{}", body(&r));
    // check() refusal comes back as the op's error
    let r = call(&g, "POST", "/v1/spaces/bank:main/op", &alice, json!({"op": "transfer", "id": "t3", "args": {"from": "alice", "to": "bob", "amount": -5}}));
    assert_eq!((r.status, body(&r)["error"].clone()), (422, json!("check_failed")), "{}", body(&r));
    // bob cannot move alice's money (policy on op:transfer)
    let r = call(&g, "POST", "/v1/spaces/bank:main/op", &bob, json!({"op": "transfer", "id": "t4", "args": {"from": "alice", "to": "bob", "amount": 5}}));
    assert_eq!(r.status, 403, "{}", body(&r));
    assert_eq!(both(&g), vec![("alice".into(), 9970), ("bob".into(), 5030)]);
}

#[test]
fn run_code_reads_with_the_narrowed_ticket_only() {
    let g = tracker();
    let bob = tk("bob", "tracker", "tracker:acme", &["read", "op"]);
    let code = r#"export default {
  async fetch(request) {
    const { input, ticket, api } = await request.json();
    console.log('asking', input.space);
    const r = await fetch(`${api}/spaces/${input.space}/query`, {
      method: "POST",
      headers: { authorization: `Bearer ${ticket}`, "content-type": "application/json" },
      body: JSON.stringify({ table: "tasks" }),
    });
    const { rows } = await r.json();
    const op = await fetch(`${api}/spaces/${input.space}/op`, { method: "POST", headers: { authorization: "Bearer " + ticket },
      body: JSON.stringify({ op: "set_status", id: "x1", args: { task: "T-1", status: "done" } }) });
    let outside;
    try { await fetch("https://example.com/"); outside = "reached"; } catch (e) { outside = String(e); }
    return Response.json({ titles: rows.map(t => t.title).sort(), op: op.status, opErr: (await op.json()).error, outside });
  },
};"#;
    let t = Instant::now();
    let r = call(&g, "POST", "/v1/run", &bob, json!({"lang": "js", "code": code, "input": {"space": "tracker:acme"}}));
    eprintln!("/v1/run via boa: {} µs", t.elapsed().as_micros());
    assert_eq!(r.status, 200, "{}", body(&r));
    let b = body(&r);
    assert_eq!(b["titles"], json!(["Fix login", "Write release notes"]), "{b}");
    assert_eq!(b["op"], json!(403), "{b}");
    assert!(b["outside"].as_str().unwrap().starts_with("TypeError: NetworkError"), "{b}");
    assert_eq!(take_console(), vec!["asking tracker:acme".to_string()]);
}

#[test]
fn budgets_end_runaway_code() {
    let input = json!({"args": {}, "rows": {}, "me": {"id": "a"}});
    for (name, body) in [
        ("while", "while (true) {}"),
        ("nested", "let n = 0; for (let i = 0; i < 1e5; i++) for (let j = 0; j < 1e5; j++) n++;"),
        ("recursion", "const f = (x) => f(x + 1); f(0);"),
        ("catch", "for (;;) { try { while (true) {} } catch (e) {} }"),
    ] {
        let code = uno_guardian::ops::wrap_js(&format!("export function apply() {{ {body} return {{}}; }}"));
        let t = Instant::now();
        let r = JsOps::default().run("js", "", &code, &input);
        let ms = t.elapsed().as_millis();
        eprintln!("{name}: {r:?} in {ms} ms");
        assert!(matches!(&r, Err(uno_guardian::RunError::Failed(m)) if m.starts_with("too_heavy") || name == "recursion"), "{name}: {r:?}");
        assert!(ms < 2000, "{name} took {ms} ms");
    }
    let r = run_function("export default { async fetch() { while (true) {} } }", "", None, Limits::RUN);
    assert!(matches!(r, Err(RunError::TooHeavy(_))), "{r:?}");
}

#[test]
fn errors_are_named() {
    assert!(matches!(run_function("export default {", "", None, Limits::OP), Err(RunError::Syntax(_))));
    assert!(matches!(run_function("export default { fetch() { throw new Error('x') } }", "", None, Limits::OP), Err(RunError::Threw(_))));
    assert!(matches!(run_function("export default { fetch() { return new Promise(() => {}) } }", "", None, Limits::OP), Err(RunError::NoAnswer)));
    assert!(matches!(run_function("export const x = 1;", "", None, Limits::OP), Err(RunError::Threw(_))));
    let o = run_function("export default { fetch(r) { return new Response('hi', { status: 201, headers: { 'content-type': 'text/plain' } }) } }", "", None, Limits::OP).unwrap();
    assert_eq!((o.status, o.content_type.as_deref(), o.body.as_str()), (201, Some("text/plain"), "hi"));
    // ops have no network
    let code = uno_guardian::ops::wrap_js("export async function apply() { await fetch('https://example.com'); return {}; }");
    let r = JsOps::default().run("js", "", &code, &json!({"args": {}, "rows": {}, "me": {}})).unwrap();
    assert_eq!((r["ok"].clone(), r["error"].clone()), (json!(false), json!("op_failed")), "{r}");
}

#[test]
fn api_prefix_is_exact() {
    assert!(under("https://g.example/v1/spaces", "https://g.example/v1"));
    assert!(under("https://g.example/v1", "https://g.example/v1/"));
    assert!(!under("https://g.example/v1x", "https://g.example/v1"));
    assert!(!under("https://g.example.evil/v1", "https://g.example"));
    assert_eq!(origin("https://g.example/v1"), "https://g.example");
}

#[test]
fn run_answer_passes_through_and_failures_are_op_failed() {
    let g = guardian();
    let t = tk("alice", "bank", "bank:main", &["read"]);
    let code = "export default { fetch() { console.log('teapot'); return new Response('short', { status: 418, headers: { 'x-mine': '1' } }) } }";
    let r = call(&g, "POST", "/v1/run", &t, json!({"lang": "js", "code": code}));
    assert_eq!((r.status, r.body.as_slice(), r.header("x-mine")), (418, b"short".as_slice(), Some("1")));
    assert_eq!(take_console(), vec!["teapot".to_string()]);
    for (code, want) in [
        ("export default { fetch() { throw new Error('boom') } }", "boom"),
        ("export default {", "build_failed"),
        ("export default { fetch() { return 42 } }", "must return a Response"),
    ] {
        let r = call(&g, "POST", "/v1/run", &t, json!({"lang": "js", "code": code}));
        let b = body(&r);
        assert_eq!((r.status, b["error"].as_str()), (422, Some("op_failed")), "{code}: {b}");
        assert!(b["message"].as_str().unwrap().contains(want), "{code}: {b}");
    }
}

/// `cargo test -p uno-jsrun --release -- --ignored --nocapture stages`: where a run's time goes.
#[test]
#[ignore]
fn stages() {
    use boa_engine::context::ContextBuilder;
    for _ in 0..3 {
        let t = Instant::now();
        let mut ctx = ContextBuilder::new().instructions_remaining(1 << 30).build().unwrap();
        let a = t.elapsed().as_micros();
        ctx.eval(Source::from_bytes(PRELUDE)).unwrap();
        let b = t.elapsed().as_micros();
        let code = uno_guardian::ops::wrap_js(include_str!("../../../foundation/demo/bank/transfer.js"));
        let m = Module::parse(Source::from_bytes(code.as_str()), None, &mut ctx).unwrap();
        let _ = m.load_link_evaluate(&mut ctx);
        ctx.run_jobs();
        let c = t.elapsed().as_micros();
        let input = json!({"args": {"from": "alice", "to": "bob", "amount": 5}, "rows": {"accounts/alice": {"owner": "alice", "balance": 10}, "accounts/bob": {"owner": "bob", "balance": 0}}, "me": {"id": "alice"}});
        let r = JsOps::default().run("js", "", &code, &input).unwrap();
        let d = t.elapsed().as_micros();
        let slow = run_function(&code, &input.to_string(), None, Limits::OP).unwrap();
        let e = t.elapsed().as_micros();
        eprintln!("context {a} µs, +prelude {} µs, +module {} µs; JsOps (fast path) {} µs {r}; as a Spark function {} µs {}", b - a, c - b, d - c, e - d, slow.body);
    }
}

/// Where the base cost of the guardian's `/v1/run` goes (trivial code, no fetch).
#[test]
#[ignore]
fn run_base() {
    let g = guardian();
    let t = tk("alice", "bank", "bank:main", &["read"]);
    let root = ticket::parse_private_key(KEY).unwrap().public();
    for _ in 0..3 {
        let a = Instant::now();
        let _ = ticket::authorize(&t, &root, 1_792_000_000, "read", None);
        let b = a.elapsed().as_micros();
        let n = ticket::attenuate(&t, &root, true, Some(1_792_000_060)).unwrap();
        let c = a.elapsed().as_micros();
        let _ = ticket::authorize(&n, &root, 1_792_000_000, "read", None);
        let d = a.elapsed().as_micros();
        let o = run_function("export default { fetch() { return new Response('hi') } }", "{}", None, Limits::RUN).unwrap();
        let e = a.elapsed().as_micros();
        let r = call(&g, "POST", "/v1/run", &t, json!({"lang": "js", "code": "export default { fetch() { return new Response('hi') } }"}));
        let f = a.elapsed().as_micros();
        eprintln!("authorize {b} µs, attenuate {} µs, authorize narrowed {} µs, trivial run_function {} µs ({}), whole /v1/run {} µs ({})", c - b, d - c, e - d, o.body, f - e, r.status);
    }
}

#[test]
#[ignore]
fn prelude_cost() {
    use boa_engine::context::ContextBuilder;
    let variants = [
        ("empty", "0"),
        ("current", PRELUDE),
        ("functions", r#"function Headers(h){this.m={};if(h)for(const k in (h.m||h))this.m[k.toLowerCase()]=String((h.m||h)[k])}
Headers.prototype.get=function(k){const v=this.m[String(k).toLowerCase()];return v===undefined?null:v};
function Response(b,i){i=i||{};this._b=b==null?'':String(b);this.status=i.status||200;this.headers=new Headers(i.headers)}
Response.prototype.text=function(){return Promise.resolve(this._b)};"#),
    ];
    for _ in 0..2 {
        for (name, src) in variants {
            let mut ctx = ContextBuilder::new().instructions_remaining(1 << 30).build().unwrap();
            ctx.register_global_callable(js_string!("__host_fetch"), 4, NativeFunction::from_fn_ptr(host_fetch)).unwrap();
            install_console(&mut ctx).unwrap();
            let t = Instant::now();
            ctx.eval(Source::from_bytes(src)).unwrap();
            eprintln!("{name}: {} µs", t.elapsed().as_micros());
        }
    }
}

#[test]
#[ignore]
fn prelude_lines() {
    use boa_engine::context::ContextBuilder;
    for _ in 0..2 {
        let mut ctx = ContextBuilder::new().instructions_remaining(1 << 30).build().unwrap();
        install_console(&mut ctx).unwrap();
        ctx.eval(Source::from_bytes("0")).unwrap();
        for l in PRELUDE.lines() {
            let t = Instant::now();
            ctx.eval(Source::from_bytes(l)).unwrap();
            eprintln!("{:>5} µs  {}", t.elapsed().as_micros(), &l[..l.len().min(60)]);
        }
    }
}

/// Cold costs, as in a cell (every call is a process's first): run alone in its own process,
/// `cargo test -p uno-jsrun --release -- --ignored --nocapture cold_` with one test per process.
#[test]
#[ignore]
fn cold_whoami_then_run() {
    let g = guardian();
    let t = tk("alice", "bank", "bank:main", &["read"]);
    for what in ["whoami", "run", "run", "whoami"] {
        let a = Instant::now();
        let r = if what == "whoami" {
            call(&g, "GET", "/v1/whoami", &t, json!(null))
        } else {
            call(&g, "POST", "/v1/run", &t, json!({"lang": "js", "code": "export default { fetch() { return new Response('hi') } }"}))
        };
        eprintln!("{what}: {} µs ({})", a.elapsed().as_micros(), r.status);
    }
}

#[test]
fn prebuilt_contexts_are_used_once() {
    prebuild(Limits::OP, Limits::RUN).unwrap();
    let code = uno_guardian::ops::wrap_js("export function apply({ args }) { return { [`t/${args.n}`]: { n: args.n } }; }");
    for n in 0..3 {
        let r = JsOps::default().run("js", "", &code, &json!({"args": {"n": n}, "rows": {}, "me": {}})).unwrap();
        assert_eq!(r["set"][format!("t/{n}")]["n"], json!(n), "{r}");
    }
    for _ in 0..2 {
        let o = run_function("globalThis.x = (globalThis.x || 0) + 1; export default { fetch() { return new Response(String(x)) } }", "", None, Limits::RUN).unwrap();
        assert_eq!(o.body, "1", "a context is never reused");
    }
}
