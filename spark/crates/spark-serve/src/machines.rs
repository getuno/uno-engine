// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno machines for Linux runs (one `run`: a function or Linux). The
//! console issues each account a child key with `boxes:write` and machine limits, named «spark ·
//! machines», and gives it in its answer to `GET /api/v1/spark/session` (`uno.rs`, `machine_key`,
//! next to `llm_key`); the gateway keeps the last one per account here (`<state>/machines/keys.json`,
//! 0600, `keys.rs`) and calls the console's boxes API with it — for an app's `env.UNO.run(...)`
//! (`spark_gw::uno_machines`, the reserved origin) and for the API's `POST /v1/run` with `cmd`
//! (docs/RUN_LINUX.md, `core/run.rs`). The key never reaches an app, a log or a client.
//!
//! The console gives `machine_key` only to the gateway itself: the sign-in request carries
//! `X-Uno-Spark-Gateway: <SPARK_UNO_GATEWAY_TOKEN_FILE's content>` (`uno.rs`, `Console`); without
//! it the answer has no key and Linux runs are refused (`no_key`). So is an account whose owner has
//! not signed in since the console started issuing machine keys, until they do.

use std::path::Path;

/// A key as the console may give it: a child `uno_…` token of the account («spark machines»,
/// `boxes:read/write` with machine limits, ~7 days), printable ASCII of a sane length. An AI key
/// is not one (it would not open the boxes API).
pub fn valid_key(k: &str) -> bool {
    k.starts_with(crate::uno::TOKEN_PREFIX) && k.len() >= 16 && k.len() <= 300 && k.bytes().all(|b| b.is_ascii_graphic()) && !k.starts_with(crate::ai::KEY_PREFIX)
}

pub struct MachineKeys(crate::keys::Keys);

impl MachineKeys {
    /// The keys kept in `dir` (a missing or unreadable file: none).
    pub fn open(dir: &Path) -> MachineKeys {
        MachineKeys(crate::keys::Keys::open(dir, valid_key, "machine_key"))
    }

    pub fn get(&self, account: u64) -> Option<String> {
        self.0.get(account)
    }

    pub fn count(&self) -> usize {
        self.0.count()
    }

    /// The console's latest word on the account: a key, or none (revoked). Written only on a change.
    pub fn set(&self, account: u64, key: Option<&str>) -> Result<(), String> {
        self.0.set(account, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_keys_are_kept_0600_and_other_kinds_are_refused() {
        let dir = std::env::temp_dir().join(format!("spark-machine-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let k = MachineKeys::open(&dir);
        k.set(7, Some("uno_machines_0123456789abcdef")).unwrap();
        assert!(k.set(8, Some("unollm_0123456789abcdef")).is_err(), "an AI key is not a machine key");
        assert!(k.set(8, Some("unoapikey_0123456789abcdef")).is_err(), "the account key never comes here");
        assert!(k.set(8, Some("uno_short")).is_err());
        assert_eq!(k.get(8), None);
        let k = MachineKeys::open(&dir);
        assert_eq!(k.get(7).as_deref(), Some("uno_machines_0123456789abcdef"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("keys.json")).unwrap().permissions().mode() & 0o777, 0o600);
        k.set(7, None).unwrap();
        assert_eq!((MachineKeys::open(&dir).get(7), k.count()), (None, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
