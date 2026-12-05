// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! `Store` over the gateway's KV (CELL_SPIKE.md §1). All keys live under `fnd/` in the app's
//! `default` namespace (the only one a Spark app gets; shared by the account's apps).
//!
//! The SDK's `get` gives no version (the gateway drops it), so `get` asks `list(prefix = key)`
//! for the version first and reads the value second: the value is never older than the version,
//! so a race costs a failed CAS, never a lost write.
use uno_guardian::{Store, StoreError};
use uno_spark::{Error, kv};

pub const NS: &str = "default";
pub const PREFIX: &str = "fnd/";
const PAGE: usize = 1000;

/// KV operations of this call (the `x-fnd-kv` header; Free allows 1000 a call).
pub static OPS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn op() {
    OPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

macro_rules! k {
    ($e:expr) => {{
        op();
        $e
    }};
}

pub struct KvStore;

fn err(op: &str, e: Error) -> StoreError {
    StoreError(format!("kv {op}: {}", e.name()))
}

fn full(key: &str) -> String {
    format!("{PREFIX}{key}")
}

impl KvStore {
    fn version(&self, k: &str) -> Result<u64, StoreError> {
        let l = k!(kv::list(NS, k, None, 1)).map_err(|e| err("list", e))?;
        Ok(match l["keys"].get(0) {
            Some(x) if x["key"].as_str() == Some(k) => x["version"].as_u64().unwrap_or(0),
            _ => 0,
        })
    }

    fn keys(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let p = full(prefix);
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let l = k!(kv::list(NS, &p, cursor.as_deref(), PAGE)).map_err(|e| err("list", e))?;
            for x in l["keys"].as_array().into_iter().flatten() {
                if let Some(k) = x["key"].as_str().and_then(|k| k.strip_prefix(PREFIX)) {
                    out.push(k.to_string());
                }
            }
            match l["cursor"].as_str() {
                Some(c) => cursor = Some(c.to_string()),
                None => return Ok(out),
            }
        }
    }
}

impl Store for KvStore {
    fn get(&self, key: &str) -> Result<Option<(Vec<u8>, u64)>, StoreError> {
        let k = full(key);
        let v = self.version(&k)?;
        Ok(k!(kv::get(NS, &k)).map_err(|e| err("get", e))?.map(|b| (b, v)))
    }

    fn put_if_absent(&self, key: &str, value: &[u8]) -> Result<bool, StoreError> {
        match k!(kv::put_with(NS, &full(key), value, None, Some(0))) {
            Ok(_) => Ok(true),
            Err(Error::Conflict) => Ok(false),
            Err(e) => Err(err("put", e)),
        }
    }

    fn put(&self, key: &str, value: &[u8]) -> Result<u64, StoreError> {
        k!(kv::put(NS, &full(key), value)).map_err(|e| err("put", e))
    }

    fn cas(&self, key: &str, expected: u64, value: &[u8]) -> Result<bool, StoreError> {
        match k!(kv::put_with(NS, &full(key), value, None, Some(expected))) {
            Ok(_) => Ok(true),
            Err(Error::Conflict) => Ok(false),
            Err(e) => Err(err("cas", e)),
        }
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        k!(kv::delete(NS, &full(key))).map_err(|e| err("delete", e))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.keys(prefix)
    }

    fn scan(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let mut out = Vec::new();
        for k in self.keys(prefix)? {
            if let Some(v) = k!(kv::get(NS, &full(&k))).map_err(|e| err("get", e))? {
                out.push((k, v));
            }
        }
        Ok(out)
    }
}
