// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! `fnd-oprun`: the op cell of the Foundation guardian (strategy/foundation/M1_SPEC.md §9, the
//! data service's §16.1 item 3). One op of a space runs here, in a cell of its own, on nothing
//! but its input: the guardian (host N `FND_RUNNER=cell:`, later the guardian PD through the cell
//! manager) hands it the op's code and `{args, rows, me}`, the cell answers `{ok, set}`, the
//! guardian checks the diff and the invariants and writes the journal. The cell imports no
//! `kv`/`fetch`/`space` host function and is given no environment: a hostile op can burn its
//! budget and nothing else.
//!
//! Request: `POST` with the JSON body
//! `{"lang": "js", "code": <what the guardian stored>, "input": {args, rows, me}, "instructions"?: n}`
//! (`code` is `wrap_js(source)` of an op module, or a Spark-style `export default { fetch }`;
//! `instructions` is the boa budget and `wall_ms` the wall budget of the run, default [`Limits::OP`] —
//! the guardian PD sends its own wall budget: a cold cell's first run on the node pays the JS engine's
//! start, which is more than 50 ms under TCG; the manager's limits bound the cell anyway). Answer: `200` with the op's JSON
//! (`{ok: true, set}` or `{ok: false, error: "check_failed" | "op_failed", message}`) as
//! `uno_jsrun::JsOps` gives it; `422 {"error": "op_failed", "message"}` when the code does not run
//! at all (syntax, budget, wrong language); `400` for a request that is not one. Header
//! `x-fnd-us`: wall time in the cell.
use serde_json::{Value, json};
use std::time::Instant;
use uno_jsrun::{JsOps, Limits};
use uno_guardian_core::{OpRunner, RunError};
use uno_spark::{Request, Response};

uno_spark::main!(handle);

fn handle(req: Request) -> Response {
    let t = Instant::now();
    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => return Response::json(400, &json!({"error": "bad_request", "message": format!("body: {e}")})),
    };
    let (Some(lang), Some(code), Some(input)) = (v["lang"].as_str(), v["code"].as_str(), v.get("input")) else {
        return Response::json(400, &json!({"error": "bad_request", "message": "want {lang, code, input}"}));
    };
    let mut limits = Limits::OP;
    if let Some(n) = v["instructions"].as_u64() {
        limits.instructions = n as usize;
    }
    if let Some(ms) = v["wall_ms"].as_u64() {
        limits.wall = std::time::Duration::from_millis(ms);
    }
    let r = JsOps { limits }.run(lang, v["code_hash"].as_str().unwrap_or(""), code, input);
    let out = match r {
        Ok(answer) => Response::json(200, &answer),
        Err(RunError::Failed(m)) => Response::json(422, &json!({"error": "op_failed", "message": m})),
        Err(RunError::Unavailable(m)) => Response::json(503, &json!({"error": "unavailable", "message": m})),
    };
    out.header("x-fnd-us", &t.elapsed().as_micros().to_string())
}
