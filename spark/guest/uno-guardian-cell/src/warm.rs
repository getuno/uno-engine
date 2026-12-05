// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Wizer init (`wizer.initialize`, feature `wizer`; build with `build.sh`): every call of a Spark
//! cell starts from the module's memory, so whatever is set up here is set up for every call.
//!
//! - Cedar builds a LALRPOP lexer (a regex set) per grammar on first use — ~0.5–1 ms natively,
//!   several ms in a seL4 cell, on every call. Both demo spaces go once through a guardian over
//!   an in-memory store here, with a throwaway key, so the parsers (and Biscuit, serde) are warm.
//! - uno-jsrun gets one op context and one `/v1/run` context built ahead (`prebuild`): a fresh
//!   instance per call means each call takes a pristine one.
//!
//! Known effect: `Math.random` and std's hash seeds are fixed in the snapshot (the same sequence
//! in every call).
use serde_json::{Value, json};
use uno_guardian::{Config, Guardian, MemStore, NativePolicy, Request, SystemClock, ticket};
use uno_jsrun::{JsOps, JsUpstream, Limits};

const KEY: &str = "0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100";
const EXPIRES: &str = "2099-01-01T00:00:00Z";

fn space(json_text: &str, policy: &str, op: &str, code: &str) -> Value {
    let mut v: Value = serde_json::from_str(json_text).unwrap_or(json!({}));
    v["policy"] = json!(policy);
    v["ops"][op]["code"] = json!(code);
    v
}

fn call(g: &Guardian<MemStore, JsOps, JsUpstream, SystemClock, NativePolicy>, method: &str, path: &str, t: &str, body: Value) {
    let _ = g.handle(&Request {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers: vec![("content-type".into(), "application/json".into()), ("authorization".into(), format!("Bearer {t}"))],
        body: serde_json::to_vec(&body).unwrap_or_default(),
    });
}

pub fn warm() {
    let Ok(key) = ticket::parse_private_key(KEY) else { return };
    let g = Guardian::uncached(MemStore::new(), JsOps::default(), JsUpstream::default(), SystemClock, Config { root: key.public(), public_url: Some("https://warm.local".into()) });
    let demos = [
        (
            "bank:warm",
            "bank",
            space(include_str!("../../../foundation/demo/bank/bank.json"), include_str!("../../../foundation/demo/bank/bank.cedar"), "transfer", include_str!("../../../foundation/demo/bank/transfer.js")),
            include_str!("../../../foundation/demo/bank/seed.json"),
            json!({"op": "transfer", "id": "w1", "args": {"from": "alice", "to": "bob", "amount": 1}}),
            "accounts",
        ),
        (
            "tracker:warm",
            "tracker",
            space(include_str!("../../../foundation/demo/tracker/tracker.json"), include_str!("../../../foundation/demo/tracker/tracker.cedar"), "set_status", include_str!("../../../foundation/demo/tracker/set_status.js")),
            include_str!("../../../foundation/demo/tracker/seed.json"),
            json!({"op": "set_status", "id": "w1", "args": {"task": "T-1", "status": "doing"}}),
            "tasks",
        ),
    ];
    for (sp, app, def, seed, op, table) in demos {
        let Ok(admin) = ticket::issue(&key, "admin", app, &[sp], &["read", "op", "admin"], EXPIRES) else { continue };
        let Ok(alice) = ticket::issue(&key, "alice", app, &[sp], &["read", "op"], EXPIRES) else { continue };
        call(&g, "PUT", &format!("/v1/spaces/{sp}"), &admin, def);
        for s in serde_json::from_str::<Vec<Value>>(seed).unwrap_or_default() {
            call(&g, "POST", &format!("/v1/spaces/{sp}/op"), &admin, s);
        }
        call(&g, "POST", &format!("/v1/spaces/{sp}/query"), &alice, json!({"table": table, "where": {"owner": {"ne": "x"}}}));
        call(&g, "POST", &format!("/v1/spaces/{sp}/op"), &alice, op);
        call(&g, "GET", &format!("/v1/spaces/{sp}/head"), &alice, Value::Null);
        call(&g, "GET", &format!("/v1/spaces/{sp}/verify"), &admin, Value::Null);
        call(&g, "GET", "/v1/whoami", &alice, Value::Null);
        let code = format!("export default {{ async fetch(r) {{ const {{ ticket, api }} = await r.json(); const q = await fetch(`${{api}}/spaces/{sp}/query`, {{ method: 'POST', headers: {{ authorization: `Bearer ${{ticket}}` }}, body: JSON.stringify({{ table: '{table}' }}) }}); console.log(q.status); return Response.json(await q.json()); }} }}");
        call(&g, "POST", "/v1/run", &alice, json!({"lang": "js", "code": code}));
    }
    let _ = uno_jsrun::take_console();
    let _ = uno_jsrun::prebuild(Limits::OP, Limits::RUN);
}
