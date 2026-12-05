// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Keys the console hands the gateway for an account (`GET /api/v1/spark/session`, `uno.rs`): the
//! Uno AI key (`ai.rs`) and the Uno machine key (`machines.rs`). One file per kind,
//! `<state>/<kind>/keys.json`, 0600, in a folder build steps do not see (`Store::PRIVATE`); the
//! last key the console gave per account, dropped when the console says the account has none.
//! A key never reaches an app's code, its log or a client: apps and the API ask through the
//! gateway, which adds it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Keys {
    path: PathBuf,
    keys: Mutex<BTreeMap<u64, String>>,
    valid: fn(&str) -> bool,
    /// How a refusal names the key (`llm_key`, `machine_key`).
    what: &'static str,
}

impl Keys {
    /// The keys kept in `dir` (a missing or unreadable file: none); `valid` says what a key of
    /// this kind looks like, anything else on disk or from the console is ignored.
    pub fn open(dir: &Path, valid: fn(&str) -> bool, what: &'static str) -> Keys {
        let path = dir.join("keys.json");
        let keys = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<u64, String>>(&b).ok())
            .map(|m| m.into_iter().filter(|(_, k)| valid(k)).collect())
            .unwrap_or_default();
        Keys { path, keys: Mutex::new(keys), valid, what }
    }

    pub fn get(&self, account: u64) -> Option<String> {
        self.keys.lock().unwrap().get(&account).cloned()
    }

    pub fn count(&self) -> usize {
        self.keys.lock().unwrap().len()
    }

    /// The console's latest word on the account: a key, or none (revoked). Written only on a change.
    pub fn set(&self, account: u64, key: Option<&str>) -> Result<(), String> {
        let mut keys = self.keys.lock().unwrap();
        let changed = match key {
            Some(k) if (self.valid)(k) => keys.insert(account, k.to_string()).as_deref() != Some(k),
            Some(_) => return Err(format!("console: {} is not a key of its kind", self.what)),
            None => keys.remove(&account).is_some(),
        };
        if !changed {
            return Ok(());
        }
        let data = serde_json::to_vec(&*keys).map_err(|e| e.to_string())?;
        crate::store::write_atomic(&self.path, &data, 0o600).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}
