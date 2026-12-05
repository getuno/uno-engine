// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `uno:spark/*` → host calls of ABI `spark` v1. The gateway sees exactly what a core module's
//! `spark.kv_get` etc. would send: bindings, tariff limits and identity are checked there. Typed
//! WIT options become the small JSON option objects of ABI v1 (written here, never parsed here).

use super::bindings::uno::spark::{ai, db, env, kv, log, secrets, space, storage, types};
use super::utf8;
use crate::host::{Invocation, MAX_ARG_BYTES};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use spark_proto::{ErrCode, HostCall, HostReply, HostResult};
use types::Error;

type R<T> = wasmtime::Result<Result<T, Error>>;

fn err(e: ErrCode) -> Error {
    match e {
        ErrCode::NotFound => Error::NotFound,
        ErrCode::BadArg => Error::BadArg,
        ErrCode::Denied => Error::Denied,
        ErrCode::Limit => Error::Limit,
        ErrCode::TooLarge => Error::TooLarge,
        ErrCode::Timeout => Error::Timeout,
        ErrCode::Unavailable => Error::Unavailable,
        ErrCode::Conflict => Error::Conflict,
        ErrCode::Internal => Error::Internal,
    }
}

/// JSON string literal (RFC 8259 escaping).
fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `{"k": v, ...}` from optional fields; `None`s are left out (ABI v1 defaults apply).
struct Obj(String);
impl Obj {
    fn new() -> Obj {
        Obj(String::from("{"))
    }
    fn sep(&mut self) {
        if self.0.len() > 1 {
            self.0.push(',');
        }
    }
    fn num(mut self, k: &str, v: Option<u64>) -> Obj {
        if let Some(v) = v {
            self.sep();
            json_str(&mut self.0, k);
            let _ = write!(self.0, ":{v}");
        }
        self
    }
    fn str(mut self, k: &str, v: Option<&str>) -> Obj {
        if let Some(v) = v {
            self.sep();
            json_str(&mut self.0, k);
            self.0.push(':');
            json_str(&mut self.0, v);
        }
        self
    }
    fn done(mut self) -> Vec<u8> {
        self.0.push('}');
        self.0.into_bytes()
    }
}

impl Invocation {
    /// Arguments are bounded like ABI v1 (`MAX_ARG_BYTES` each).
    fn uno(&mut self, sizes: &[usize], call: HostCall) -> HostResult {
        if sizes.iter().any(|&n| n > MAX_ARG_BYTES) {
            return Err(ErrCode::TooLarge);
        }
        self.call(call)
    }
}

fn unit(r: HostResult) -> Result<(), Error> {
    match r {
        Ok(HostReply::Unit) => Ok(()),
        Ok(_) => Err(Error::Internal),
        Err(e) => Err(err(e)),
    }
}

fn int(r: HostResult) -> Result<i64, Error> {
    match r {
        Ok(HostReply::Int(n)) => Ok(n),
        Ok(_) => Err(Error::Internal),
        Err(e) => Err(err(e)),
    }
}

/// `NotFound` → `none`.
fn maybe_bytes(r: HostResult) -> Result<Option<Vec<u8>>, Error> {
    match r {
        Ok(HostReply::Bytes(b)) => Ok(Some(b)),
        Ok(_) => Err(Error::Internal),
        Err(ErrCode::NotFound) => Ok(None),
        Err(e) => Err(err(e)),
    }
}

fn text(r: HostResult) -> Result<String, Error> {
    utf8(r).map_err(err)
}

impl types::Host for Invocation {}

impl kv::Host for Invocation {
    fn get(&mut self, ns: String, key: String) -> R<Option<Vec<u8>>> {
        let r = self.uno(&[ns.len(), key.len()], HostCall::KvGet { ns: ns.into_bytes(), key: key.into_bytes() });
        Ok(maybe_bytes(r))
    }

    fn put(&mut self, ns: String, key: String, value: Vec<u8>, o: kv::PutOptions) -> R<u64> {
        let opts = Obj::new().num("ttl", o.ttl).num("if_version", o.if_version).done();
        let r = self.uno(&[ns.len(), key.len(), value.len()], HostCall::KvPut { ns: ns.into_bytes(), key: key.into_bytes(), value, opts });
        Ok(int(r).map(|v| v as u64))
    }

    fn delete(&mut self, ns: String, key: String) -> R<()> {
        let r = self.uno(&[ns.len(), key.len()], HostCall::KvDelete { ns: ns.into_bytes(), key: key.into_bytes() });
        Ok(unit(r))
    }

    fn list(&mut self, ns: String, o: kv::ListOptions) -> R<String> {
        let opts = Obj::new().str("prefix", o.prefix.as_deref()).str("cursor", o.cursor.as_deref()).num("limit", o.limit.map(u64::from)).done();
        let r = self.uno(&[ns.len(), opts.len()], HostCall::KvList { ns: ns.into_bytes(), opts });
        Ok(text(r))
    }

    fn incr(&mut self, ns: String, key: String, delta: i64) -> R<i64> {
        let r = self.uno(&[ns.len(), key.len()], HostCall::KvIncr { ns: ns.into_bytes(), key: key.into_bytes(), delta });
        Ok(int(r))
    }
}

impl storage::Host for Invocation {
    fn get(&mut self, path: String) -> R<Option<Vec<u8>>> {
        let r = self.uno(&[path.len()], HostCall::StorageGet { path: path.into_bytes() });
        Ok(maybe_bytes(r))
    }

    fn put(&mut self, path: String, data: Vec<u8>, content_type: String) -> R<()> {
        let r = self.uno(&[path.len(), data.len(), content_type.len()], HostCall::StoragePut {
            path: path.into_bytes(),
            data,
            content_type: content_type.into_bytes(),
        });
        Ok(unit(r))
    }

    fn delete(&mut self, path: String) -> R<()> {
        let r = self.uno(&[path.len()], HostCall::StorageDelete { path: path.into_bytes() });
        Ok(unit(r))
    }

    fn list(&mut self, prefix: String, limit: Option<u32>) -> R<String> {
        let opts = Obj::new().str("prefix", Some(&prefix)).num("limit", limit.map(u64::from)).done();
        let r = self.uno(&[opts.len()], HostCall::StorageList { opts });
        Ok(text(r))
    }

    fn signed_url(&mut self, path: String, method: String, ttl: Option<u64>) -> R<String> {
        let opts = Obj::new().str("method", Some(&method)).num("ttl", ttl).done();
        let r = self.uno(&[path.len(), opts.len()], HostCall::StorageUrl { path: path.into_bytes(), opts });
        Ok(text(r))
    }
}

impl db::Host for Invocation {
    fn query(&mut self, db: String, sql: String, params_json: String) -> R<String> {
        let r = self.uno(&[db.len(), sql.len(), params_json.len()], HostCall::DbQuery {
            db: db.into_bytes(),
            sql: sql.into_bytes(),
            params: params_json.into_bytes(),
        });
        Ok(text(r))
    }

    fn batch(&mut self, db: String, statements_json: String) -> R<String> {
        let r = self.uno(&[db.len(), statements_json.len()], HostCall::DbBatch { db: db.into_bytes(), stmts: statements_json.into_bytes() });
        Ok(text(r))
    }
}

impl ai::Host for Invocation {
    fn chat(&mut self, request_json: String) -> R<String> {
        let r = self.uno(&[request_json.len()], HostCall::AiChat { req: request_json.into_bytes() });
        Ok(text(r))
    }
}

impl space::Host for Invocation {
    fn query(&mut self, space: String, request_json: String) -> R<String> {
        let ticket = self.space_ticket();
        let r = self.uno(&[space.len(), request_json.len()], HostCall::SpaceQuery { space: space.into_bytes(), req: request_json.into_bytes(), ticket });
        Ok(text(r))
    }

    fn op(&mut self, space: String, request_json: String) -> R<String> {
        let ticket = self.space_ticket();
        let r = self.uno(&[space.len(), request_json.len()], HostCall::SpaceOp { space: space.into_bytes(), req: request_json.into_bytes(), ticket });
        Ok(text(r))
    }

    fn head(&mut self, space: String) -> R<String> {
        let ticket = self.space_ticket();
        let r = self.uno(&[space.len()], HostCall::SpaceHead { space: space.into_bytes(), ticket });
        Ok(text(r))
    }
}

impl env::Host for Invocation {
    fn get(&mut self, name: String) -> R<Option<String>> {
        let r = self.uno(&[name.len()], HostCall::EnvGet { name: name.into_bytes() });
        Ok(match maybe_bytes(r) {
            Ok(Some(b)) => String::from_utf8(b).map(Some).map_err(|_| Error::Internal),
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        })
    }
}

impl secrets::Host for Invocation {
    fn equals(&mut self, name: String, data: Vec<u8>) -> R<bool> {
        let r = self.uno(&[name.len(), data.len()], HostCall::SecretEq { name: name.into_bytes(), data });
        Ok(int(r).map(|v| v != 0))
    }

    fn hmac(&mut self, name: String, algorithm: String, data: Vec<u8>) -> R<Vec<u8>> {
        let r = self.uno(&[name.len(), algorithm.len(), data.len()], HostCall::SecretHmac {
            name: name.into_bytes(),
            alg: algorithm.into_bytes(),
            data,
        });
        Ok(match maybe_bytes(r) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(Error::NotFound),
            Err(e) => Err(e),
        })
    }
}

impl log::Host for Invocation {
    /// Levels as in ABI v1: 0 debug, 1 info, 2 warn, 3 error. Same per-invocation budget.
    fn write(&mut self, level: log::Level, message: String) -> wasmtime::Result<()> {
        let level = match level {
            log::Level::Debug => 0,
            log::Level::Info => 1,
            log::Level::Warn => 2,
            log::Level::Error => 3,
        };
        self.log(level, message.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_json() {
        assert_eq!(Obj::new().done(), b"{}");
        assert_eq!(Obj::new().num("ttl", Some(60)).num("if_version", None).done(), br#"{"ttl":60}"#);
        let o = Obj::new().str("prefix", Some("a\"b\\c\n\u{1}é")).num("limit", Some(5)).done();
        assert_eq!(o, r#"{"prefix":"a\"b\\c\n\u0001é","limit":5}"#.as_bytes());
    }
}
