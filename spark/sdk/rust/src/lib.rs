// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Uno Spark SDK for Rust (guest side, ABI `spark` v1 — docs/S1_DESIGN.md §4–§5).
//!
//! ```ignore
//! use uno_spark::{Request, Response, kv};
//! uno_spark::main!(handle);
//! fn handle(req: Request) -> Response {
//!     let n = kv::incr("default", "hits", 1).unwrap_or(0);
//!     Response::text(200, &format!("hit #{n} at {}", req.url))
//! }
//! ```
//! Build: `cargo build --release --target wasm32-wasip1` (std I/O, env, files, clocks and random
//! work through WASI: println! goes to the Spark's log, std::fs reads the deploy bundle) or
//! `--target wasm32-unknown-unknown` (no WASI imports at all); crate-type `cdylib`; then
//! `uno spark deploy`.

use serde_json::{Value, json};

#[allow(clippy::too_many_arguments)]
pub mod sys {
    #[link(wasm_import_module = "spark")]
    unsafe extern "C" {
        pub fn log(level: u32, ptr: *const u8, len: usize);
        pub fn buf_len(h: u32) -> i64;
        pub fn buf_read(h: u32, off: u32, ptr: *mut u8, len: usize) -> i64;
        pub fn buf_drop(h: u32);
        pub fn req_head() -> i64;
        pub fn req_body() -> i64;
        pub fn respond(hp: *const u8, hl: usize, bp: *const u8, bl: usize) -> i64;
        pub fn kv_get(np: *const u8, nl: usize, kp: *const u8, kl: usize) -> i64;
        pub fn kv_put(np: *const u8, nl: usize, kp: *const u8, kl: usize, vp: *const u8, vl: usize, op: *const u8, ol: usize) -> i64;
        pub fn kv_delete(np: *const u8, nl: usize, kp: *const u8, kl: usize) -> i64;
        pub fn kv_list(np: *const u8, nl: usize, op: *const u8, ol: usize) -> i64;
        pub fn kv_incr(np: *const u8, nl: usize, kp: *const u8, kl: usize, delta: i64, out: *mut i64) -> i64;
        pub fn storage_get(pp: *const u8, pl: usize) -> i64;
        pub fn storage_put(pp: *const u8, pl: usize, dp: *const u8, dl: usize, cp: *const u8, cl: usize) -> i64;
        pub fn storage_delete(pp: *const u8, pl: usize) -> i64;
        pub fn storage_list(op: *const u8, ol: usize) -> i64;
        pub fn storage_url(pp: *const u8, pl: usize, op: *const u8, ol: usize) -> i64;
        pub fn db_query(dp: *const u8, dl: usize, sp: *const u8, sl: usize, pp: *const u8, pl: usize) -> i64;
        pub fn db_batch(dp: *const u8, dl: usize, sp: *const u8, sl: usize) -> i64;
        pub fn ai_chat(rp: *const u8, rl: usize) -> i64;
        pub fn fetch(hp: *const u8, hl: usize, bp: *const u8, bl: usize, out: *mut u32) -> i64;
        pub fn env_get(np: *const u8, nl: usize) -> i64;
        pub fn secret_eq(np: *const u8, nl: usize, dp: *const u8, dl: usize) -> i64;
        pub fn secret_hmac(np: *const u8, nl: usize, ap: *const u8, al: usize, dp: *const u8, dl: usize) -> i64;
        pub fn space_query(sp: *const u8, sl: usize, rp: *const u8, rl: usize) -> i64;
        pub fn space_op(sp: *const u8, sl: usize, rp: *const u8, rl: usize) -> i64;
        pub fn space_head(sp: *const u8, sl: usize) -> i64;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NotFound,
    BadArg,
    Denied,
    Limit,
    TooLarge,
    Timeout,
    Unavailable,
    Conflict,
    Internal,
    Unknown(i64),
}

impl Error {
    fn from_code(c: i64) -> Error {
        match c {
            -1 => Error::NotFound,
            -2 => Error::BadArg,
            -3 => Error::Denied,
            -4 => Error::Limit,
            -5 => Error::TooLarge,
            -6 => Error::Timeout,
            -7 => Error::Unavailable,
            -8 => Error::Conflict,
            -9 => Error::Internal,
            c => Error::Unknown(c),
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Error::NotFound => "not_found",
            Error::BadArg => "bad_arg",
            Error::Denied => "denied",
            Error::Limit => "limit",
            Error::TooLarge => "too_large",
            Error::Timeout => "timeout",
            Error::Unavailable => "unavailable",
            Error::Conflict => "conflict",
            Error::Internal => "internal",
            Error::Unknown(_) => "unknown",
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

fn check(r: i64) -> Result<i64> {
    if r < 0 { Err(Error::from_code(r)) } else { Ok(r) }
}

/// Read a host buffer into a Vec and free it.
fn take(h: i64) -> Result<Vec<u8>> {
    let h = check(h)? as u32;
    let n = check(unsafe { sys::buf_len(h) })? as usize;
    let mut v = vec![0u8; n];
    let got = unsafe { sys::buf_read(h, 0, v.as_mut_ptr(), n) };
    unsafe { sys::buf_drop(h) };
    v.truncate(check(got)? as usize);
    Ok(v)
}

fn take_json(h: i64) -> Result<Value> {
    serde_json::from_slice(&take(h)?).map_err(|_| Error::Internal)
}

pub fn log(msg: &str) {
    unsafe { sys::log(1, msg.as_ptr(), msg.len()) }
}

pub fn log_error(msg: &str) {
    unsafe { sys::log(3, msg.as_ptr(), msg.len()) }
}

// ---------------------------------------------------------------- HTTP in/out

pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    fn read() -> Result<Request> {
        let head = take_json(unsafe { sys::req_head() })?;
        let body = take(unsafe { sys::req_body() })?;
        Ok(Request {
            method: head["method"].as_str().unwrap_or("GET").to_string(),
            url: head["url"].as_str().unwrap_or("/").to_string(),
            headers: serde_json::from_value(head["headers"].clone()).unwrap_or_default(),
            body,
        })
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    /// Path and query: `https://app.example.com/a?b=1` → `/a?b=1`.
    pub fn path(&self) -> &str {
        let rest = self.url.split_once("://").map(|(_, r)| r).unwrap_or(&self.url);
        rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
    }
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Response {
        Response { status, headers: Vec::new(), body: body.into() }
    }
    pub fn text(status: u16, s: &str) -> Response {
        Response::new(status, s).header("Content-Type", "text/plain; charset=utf-8")
    }
    pub fn json(status: u16, v: &Value) -> Response {
        Response::new(status, v.to_string()).header("Content-Type", "application/json")
    }
    pub fn header(mut self, k: &str, v: &str) -> Response {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }
    fn send(&self) -> Result<()> {
        let head = json!({"status": self.status, "headers": self.headers}).to_string();
        check(unsafe { sys::respond(head.as_ptr(), head.len(), self.body.as_ptr(), self.body.len()) }).map(|_| ())
    }
}

#[doc(hidden)]
pub fn __run(f: fn(Request) -> Response) -> i32 {
    std::panic::set_hook(Box::new(|info| log_error(&info.to_string())));
    let Ok(req) = Request::read() else { return 1 };
    match f(req).send() {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// Declare the request handler: `uno_spark::main!(handle);` with `fn handle(Request) -> Response`.
#[macro_export]
macro_rules! main {
    ($f:path) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn spark_handle() -> i32 {
            $crate::__run($f)
        }
    };
}

// ---------------------------------------------------------------- KV

pub mod kv {
    use super::*;

    pub fn get(ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        match take(unsafe { sys::kv_get(ns.as_ptr(), ns.len(), key.as_ptr(), key.len()) }) {
            Ok(v) => Ok(Some(v)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// Returns the new version (1 for a new key).
    pub fn put(ns: &str, key: &str, value: &[u8]) -> Result<u64> {
        put_with(ns, key, value, None, None)
    }
    /// `ttl` in seconds (≥ 60); `if_version`: write only if the current version matches (0 = absent),
    /// otherwise `Error::Conflict`.
    pub fn put_with(ns: &str, key: &str, value: &[u8], ttl: Option<u64>, if_version: Option<u64>) -> Result<u64> {
        let o = json!({"ttl": ttl, "if_version": if_version}).to_string();
        check(unsafe { sys::kv_put(ns.as_ptr(), ns.len(), key.as_ptr(), key.len(), value.as_ptr(), value.len(), o.as_ptr(), o.len()) })
            .map(|v| v as u64)
    }
    pub fn delete(ns: &str, key: &str) -> Result<()> {
        check(unsafe { sys::kv_delete(ns.as_ptr(), ns.len(), key.as_ptr(), key.len()) }).map(|_| ())
    }
    /// `{"keys": [{"key", "version", "expires_at"}], "cursor": null | "..."}`
    pub fn list(ns: &str, prefix: &str, cursor: Option<&str>, limit: usize) -> Result<Value> {
        let o = json!({"prefix": prefix, "cursor": cursor, "limit": limit}).to_string();
        take_json(unsafe { sys::kv_list(ns.as_ptr(), ns.len(), o.as_ptr(), o.len()) })
    }
    /// Atomic counter; the value is stored as decimal text.
    pub fn incr(ns: &str, key: &str, delta: i64) -> Result<i64> {
        let mut out = 0i64;
        check(unsafe { sys::kv_incr(ns.as_ptr(), ns.len(), key.as_ptr(), key.len(), delta, &mut out) })?;
        Ok(out)
    }
}

// ---------------------------------------------------------------- Cloud storage

pub mod storage {
    use super::*;

    pub fn get(path: &str) -> Result<Vec<u8>> {
        take(unsafe { sys::storage_get(path.as_ptr(), path.len()) })
    }
    pub fn put(path: &str, data: &[u8], content_type: &str) -> Result<()> {
        check(unsafe { sys::storage_put(path.as_ptr(), path.len(), data.as_ptr(), data.len(), content_type.as_ptr(), content_type.len()) })
            .map(|_| ())
    }
    pub fn delete(path: &str) -> Result<()> {
        check(unsafe { sys::storage_delete(path.as_ptr(), path.len()) }).map(|_| ())
    }
    /// `{"objects": [{"path", "size"}]}`
    pub fn list(prefix: &str, limit: usize) -> Result<Value> {
        let o = json!({"prefix": prefix, "limit": limit}).to_string();
        take_json(unsafe { sys::storage_list(o.as_ptr(), o.len()) })
    }
    /// Pre-signed URL so big files do not pass through the Spark. `method`: "GET" or "PUT".
    pub fn signed_url(path: &str, method: &str, ttl_s: u64) -> Result<String> {
        let o = json!({"method": method, "ttl": ttl_s}).to_string();
        take(unsafe { sys::storage_url(path.as_ptr(), path.len(), o.as_ptr(), o.len()) })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

// ---------------------------------------------------------------- Postgres over HTTP

pub mod db {
    use super::*;

    /// `{"columns": [...], "rows": [[...]], "rowCount": n}`
    pub fn query(db: &str, sql: &str, params: &Value) -> Result<Value> {
        let p = params.to_string();
        take_json(unsafe { sys::db_query(db.as_ptr(), db.len(), sql.as_ptr(), sql.len(), p.as_ptr(), p.len()) })
    }
    /// One transaction: `[{"sql": "...", "params": [...]}, ...]`.
    pub fn batch(db: &str, stmts: &Value) -> Result<Value> {
        let s = stmts.to_string();
        take_json(unsafe { sys::db_batch(db.as_ptr(), db.len(), s.as_ptr(), s.len()) })
    }
}

// ---------------------------------------------------------------- Uno AI

pub mod ai {
    use super::*;

    /// OpenAI chat-completions request (model may be omitted or "default"); returns the response JSON.
    pub fn chat(req: &Value) -> Result<Value> {
        let r = req.to_string();
        take_json(unsafe { sys::ai_chat(r.as_ptr(), r.len()) })
    }
}

// ---------------------------------------------------------------- Uno Foundation spaces

/// Spaces of Uno Foundation (WIT `uno:spark/space`): data the Guardian guards. The function's
/// rights are the user's ticket of the request ∩ its ceiling (the manifest's `ticket` line), or a
/// service ticket `fn:<account>:<app>` for one call; the space's policy decides inside.
///
/// ```ignore
/// use uno_spark::space;
/// let bank = space::space("bank:main");
/// let mine = bank.query(&json!({"table": "accounts"}))?;
/// bank.op("transfer", &json!({"from": "alice", "to": "bob", "amount": 100}), "pay-42")?;
/// ```
pub mod space {
    use super::*;

    /// Why a space call did not give an answer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SpaceError {
        /// The call itself: `Denied` (the function has no ceiling for spaces), `Limit`,
        /// `Unavailable` (the Guardian did not answer), …
        Call(Error),
        /// The Guardian refused: `code` is its machine code (`ticket_invalid`, `denied_by_policy`,
        /// `invariant_failed`, `check_failed`, `id_reused`, `conflict`, …), `status` its HTTP status.
        Refused { code: String, message: String, status: u16 },
    }

    impl From<Error> for SpaceError {
        fn from(e: Error) -> SpaceError {
            SpaceError::Call(e)
        }
    }

    pub type SpaceResult<T> = std::result::Result<T, SpaceError>;

    fn answer(h: i64) -> SpaceResult<Value> {
        let v = take_json(h)?;
        match v.get("error").and_then(Value::as_str) {
            Some(code) => Err(SpaceError::Refused {
                code: code.to_string(),
                message: v["message"].as_str().unwrap_or_default().to_string(),
                status: v["status"].as_u64().unwrap_or(0) as u16,
            }),
            None => Ok(v),
        }
    }

    /// `POST /v1/spaces/{space}/query`: `{"table", "where"?, "order"?, "limit"?}` → `{"rows", "pos"}`.
    pub fn query(space: &str, req: &Value) -> SpaceResult<Value> {
        let r = req.to_string();
        answer(unsafe { sys::space_query(space.as_ptr(), space.len(), r.as_ptr(), r.len()) })
    }

    /// `POST /v1/spaces/{space}/op` as is: `{"op", "args", "id", "if"?}` → `{"ok", "pos", "hash"}`.
    pub fn op_request(space: &str, req: &Value) -> SpaceResult<Value> {
        let r = req.to_string();
        answer(unsafe { sys::space_op(space.as_ptr(), space.len(), r.as_ptr(), r.len()) })
    }

    /// An operation (or a builtin: `insert`, `update`, `delete`). `id`: your retry id — the same
    /// id with the same call is answered once, never done twice.
    pub fn op(space: &str, name: &str, args: &Value, id: &str) -> SpaceResult<Value> {
        op_request(space, &json!({"op": name, "args": args, "id": id}))
    }

    /// `{"pos", "hash"}`: poll it to see changes.
    pub fn head(space: &str) -> SpaceResult<Value> {
        answer(unsafe { sys::space_head(space.as_ptr(), space.len()) })
    }

    /// A space by id, for calls without repeating it.
    #[derive(Debug, Clone, Copy)]
    pub struct Space<'a>(pub &'a str);

    pub fn space(id: &str) -> Space<'_> {
        Space(id)
    }

    impl Space<'_> {
        pub fn query(&self, req: &Value) -> SpaceResult<Value> {
            query(self.0, req)
        }
        pub fn op(&self, name: &str, args: &Value, id: &str) -> SpaceResult<Value> {
            op(self.0, name, args, id)
        }
        pub fn head(&self) -> SpaceResult<Value> {
            head(self.0)
        }
    }
}

// ---------------------------------------------------------------- fetch

pub struct FetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn fetch(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<FetchResponse> {
    let head = json!({"method": method, "url": url, "headers": headers}).to_string();
    let mut body_h = 0u32;
    let hh = unsafe { sys::fetch(head.as_ptr(), head.len(), body.as_ptr(), body.len(), &mut body_h) };
    let h = take_json(hh)?;
    let body = take(body_h as i64)?;
    Ok(FetchResponse {
        status: h["status"].as_u64().unwrap_or(0) as u16,
        headers: serde_json::from_value(h["headers"].clone()).unwrap_or_default(),
        body,
    })
}

// ---------------------------------------------------------------- env and secrets

pub mod env {
    use super::*;

    /// Public variable, or a secret placeholder that the gateway expands in `fetch` to the
    /// secret's allowed hosts (the raw value only for secrets marked readable).
    pub fn get(name: &str) -> Option<String> {
        take(unsafe { sys::env_get(name.as_ptr(), name.len()) }).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
    }
    /// Constant-time comparison with a secret (e.g. Telegram's X-Telegram-Bot-Api-Secret-Token).
    pub fn secret_eq(name: &str, data: &[u8]) -> Result<bool> {
        check(unsafe { sys::secret_eq(name.as_ptr(), name.len(), data.as_ptr(), data.len()) }).map(|v| v == 1)
    }
    /// HMAC-SHA256 with a secret as the key (e.g. Stripe webhook signatures).
    pub fn secret_hmac_sha256(name: &str, data: &[u8]) -> Result<Vec<u8>> {
        let alg = "sha256";
        take(unsafe { sys::secret_hmac(name.as_ptr(), name.len(), alg.as_ptr(), alg.len(), data.as_ptr(), data.len()) })
    }
}
