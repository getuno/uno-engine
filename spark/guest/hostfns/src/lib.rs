// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! S1 test guest: the request body is `{"ops": [{"op": "...", ...}, ...]}`; every op runs one
//! host function (or a CPU/memory stress) and the response lists the results in order.
use serde_json::{Value, json};
use uno_spark::{Error, Request, Response, ai, db, env, kv, space, storage};

mod floats;

uno_spark::main!(handle);

fn handle(req: Request) -> Response {
    // S3b (request bodies up to 10 MiB at the entry): with `x-body-len` the body is not ops but
    // data — the answer is its length and FNV-1a, and it is never parsed (no second copy in the cell)
    if req.header("x-body-len").is_some() {
        return Response::json(200, &json!({"len": req.body.len(), "fnv": fnv(&req.body)}));
    }
    let body: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
    // A call by a timer (env.TIMERS) leaves what it came with in KV under `record`/<attempt>;
    // `fail_first: n` answers 503 to the first n calls counted under `fail_key` (a timer's retry).
    if let Some(k) = body["record"].as_str() {
        let h = |n: &str| req.header(n).map(str::to_string);
        let seen = json!({"timer": h("x-uno-spark-timer"), "at": h("x-uno-spark-timer-at"), "attempt": h("x-uno-spark-attempt"),
            "ua": h("user-agent"), "method": req.method, "path": req.path()});
        let _ = kv::put("default", &format!("{k}/{}", h("x-uno-spark-attempt").unwrap_or_default()), seen.to_string().as_bytes());
    }
    if let (Some(n), Some(k)) = (body["fail_first"].as_i64(), body["fail_key"].as_str()) {
        if kv::incr("default", k, 1).unwrap_or(0) <= n {
            return Response::json(503, &json!({"error": "not yet", "path": req.path()}));
        }
    }
    // `env.AI` with `stream: true` (docs/STREAMING.md): the model's events are the answer's body —
    // the head the host gave (with the stream's token) passed on as it is, the body empty
    if let Some(p) = body["ai_stream"].as_str() {
        return match ai::chat(&json!({"stream": true, "messages": [{"role": "user", "content": p}]})) {
            Ok(v) => Response { status: v["status"].as_u64().unwrap_or(200) as u16, headers: serde_json::from_value(v["headers"].clone()).unwrap_or_default(), body: Vec::new() },
            Err(e) => Response::json(200, &json!({"err": e.name()})),
        };
    }
    let ops = body["ops"].as_array().cloned().unwrap_or_default();
    let results: Vec<Value> = ops.iter().map(run).collect();
    Response::json(200, &json!({"path": req.path(), "results": results}))
}

fn r<T: Into<Value>>(x: Result<T, Error>) -> Value {
    match x {
        Ok(v) => json!({"ok": v.into()}),
        Err(e) => json!({"err": e.name()}),
    }
}

/// A space call: the answer, a refusal by the Guardian (`{"refused": code, "status"}`), or the
/// call's own error.
fn sp(x: Result<Value, space::SpaceError>) -> Value {
    match x {
        Ok(v) => json!({"ok": v}),
        Err(space::SpaceError::Refused { code, status, .. }) => json!({"refused": code, "status": status}),
        Err(space::SpaceError::Call(e)) => json!({"err": e.name()}),
    }
}

fn st<'a>(op: &'a Value, k: &str) -> &'a str {
    op[k].as_str().unwrap_or("")
}

/// `n` bytes: `a`..`z` over and over (servecheck makes the same).
fn fill(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 26) as u8).collect()
}

/// FNV-1a, 64 bits, as a hex string (servecheck computes the same).
fn fnv(b: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &x in b {
        h = (h ^ x as u64).wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Standard base64 with padding (no crate in the guest for it).
fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

fn lossy(b: Vec<u8>) -> String {
    String::from_utf8_lossy(&b).into_owned()
}

fn run(op: &Value) -> Value {
    let ns = op["ns"].as_str().unwrap_or("default");
    match st(op, "op") {
        "space_query" => sp(space::query(st(op, "space"), &op["req"])),
        "space_op" => sp(space::op(st(op, "space"), st(op, "name"), &op["args"], st(op, "id"))),
        "space_head" => sp(space::head(st(op, "space"))),
        "kv_get" => r(kv::get(ns, st(op, "key")).map(|v| v.map(lossy))),
        "kv_put" => r(kv::put_with(ns, st(op, "key"), st(op, "value").as_bytes(), op["ttl"].as_u64(), op["if_version"].as_u64())),
        // D1b step 3 (values over one ring message): the value made here, `len` bytes of a known
        // pattern, so the request stays small; read back as its length and FNV-1a hash only.
        "kv_put_fill" => r(kv::put_with(ns, st(op, "key"), &fill(op["len"].as_u64().unwrap_or(0) as usize), None, None)),
        // D1b (env.KV.batch with large values): puts of `len` bytes of the pattern, one per key of
        // `keys`, built here and sent as the SDKs send a batch (a fetch to kv.uno.invalid); the
        // answer is its status and body.
        "kv_batch_fill" => {
            let len = op["len"].as_u64().unwrap_or(0) as usize;
            // `b64`: the value as a binary one is sent (`value_b64`, the JSON ~4/3 of it)
            let b = fill(len);
            let put = |k: &Value| if op["b64"] == json!(true) { json!({"op": "put", "key": k, "value_b64": b64(&b)}) } else { json!({"op": "put", "key": k, "value": String::from_utf8_lossy(&b)}) };
            let ops: Vec<Value> = op["keys"].as_array().map(|ks| ks.iter().map(put).collect()).unwrap_or_default();
            let body = json!({"ops": ops}).to_string();
            r(uno_spark::fetch("POST", "https://kv.uno.invalid/v1/batch", &[("content-type", "application/json")], body.as_bytes())
                .map(|x| json!({"status": x.status, "body": lossy(x.body)})))
        }
        "kv_get_len" => r(kv::get(ns, st(op, "key")).map(|v| v.map(|b| json!({"len": b.len(), "fnv": fnv(&b)})))),
        // S3b (response bodies in parts): an answer of `len` bytes of the same pattern.
        "big_reply" => json!({"ok": String::from_utf8(fill(op["len"].as_u64().unwrap_or(0) as usize)).unwrap_or_default()}),
        "kv_delete" => r(kv::delete(ns, st(op, "key")).map(|_| Value::Null)),
        "kv_list" => r(kv::list(ns, st(op, "prefix"), op["cursor"].as_str(), op["limit"].as_u64().unwrap_or(100) as usize)),
        "kv_incr" => r(kv::incr(ns, st(op, "key"), op["delta"].as_i64().unwrap_or(1))),
        "storage_put" => r(storage::put(st(op, "path"), st(op, "data").as_bytes(), "text/plain").map(|_| Value::Null)),
        "storage_get" => r(storage::get(st(op, "path")).map(lossy)),
        "storage_list" => r(storage::list(st(op, "prefix"), 100)),
        "storage_delete" => r(storage::delete(st(op, "path")).map(|_| Value::Null)),
        "storage_url" => r(storage::signed_url(st(op, "path"), "GET", 600)),
        "db_query" => r(db::query(st(op, "db"), st(op, "sql"), &op["params"])),
        "db_batch" => r(db::batch(st(op, "db"), &op["stmts"])),
        "ai" => r(ai::chat(&json!({"messages": [{"role": "user", "content": st(op, "prompt")}]}))),
        "fetch" => {
            let headers: Vec<(String, String)> = serde_json::from_value(op["headers"].clone()).unwrap_or_default();
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            r(uno_spark::fetch(op["method"].as_str().unwrap_or("GET"), st(op, "url"), &h, st(op, "body").as_bytes())
                .map(|x| json!({"status": x.status, "body": lossy(x.body)})))
        }
        "fetch_fill" => {
            // a large fetch (GAPS S4, fetch/fetchcheck.py `big_checks`): the body is `len` bytes of
            // `fill` and then `tail` (or env.get(`tail_env`): a secret's placeholder); the answer
            // comes back as its length, FNV-1a and first 200 bytes, not megabytes of JSON
            let headers: Vec<(String, String)> = serde_json::from_value(op["headers"].clone()).unwrap_or_default();
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let mut body = fill(op["len"].as_u64().unwrap_or(0) as usize);
            match op["tail_env"].as_str() {
                Some(n) => body.extend_from_slice(env::get(n).unwrap_or_default().as_bytes()),
                None => body.extend_from_slice(st(op, "tail").as_bytes()),
            }
            let method = op["method"].as_str().unwrap_or(if body.is_empty() { "GET" } else { "POST" });
            r(uno_spark::fetch(method, st(op, "url"), &h, &body).map(|x| {
                let head = lossy(x.body[..x.body.len().min(200)].to_vec());
                json!({"status": x.status, "len": x.body.len(), "fnv": fnv(&x.body), "head": head})
            }))
        }
        "fetch_with_secret" => {
            // URL is built from a template: `{SECRET}` is replaced with env.get(secret)
            let secret = env::get(st(op, "secret")).unwrap_or_default();
            let url = st(op, "url").replace("{SECRET}", &secret);
            r(uno_spark::fetch("GET", &url, &[], b"").map(|x| json!({"status": x.status, "body": lossy(x.body)})))
        }
        "env" => json!({"ok": env::get(st(op, "name"))}),
        "secret_eq" => r(env::secret_eq(st(op, "name"), st(op, "data").as_bytes())),
        "secret_hmac" => r(env::secret_hmac_sha256(st(op, "name"), st(op, "data").as_bytes())
            .map(|m| m.iter().map(|b| format!("{b:02x}")).collect::<String>())),
        "log" => {
            uno_spark::log(st(op, "msg"));
            json!({"ok": null})
        }
        "burn" => {
            // pure CPU: n rounds of a cheap LCG
            let n = op["n"].as_u64().unwrap_or(0);
            let mut x = 1u64;
            for i in 0..n {
                x = core::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(i));
            }
            json!({"ok": x})
        }
        "oom" => {
            let v = vec![7u8; 1 << 30];
            json!({"ok": core::hint::black_box(v).len()})
        }
        "dirty" => {
            // fill `mb` MiB of fresh memory with a pattern (leaves it dirty for whoever comes next)
            let v = vec![0xa5u8; (op["mb"].as_u64().unwrap_or(1) as usize) << 20];
            json!({"ok": core::hint::black_box(v).len()})
        }
        // Float and vector arithmetic with a known answer (floats.rs): the gateway's suites compare
        // the lines with the same code run on the host.
        "floats" => json!({"ok": floats::float_set()}),
        "simd" => json!({"ok": floats::simd_got()}),
        "panic" => panic!("boom from guest"),
        other => json!({"err": format!("unknown op {other}")}),
    }
}
