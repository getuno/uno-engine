// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno AI for the apps (`env.AI.chat`): the client pays from their own AI
//! balance and Uno AI hours, never with a key of ours. The console issues each account a child key
//! `unollm_…` named «spark» (the client sees and limits it among their keys) and gives it in its
//! answer to `GET /api/v1/spark/session` (`uno.rs`); the gateway keeps the last one per account
//! here and calls the model gateway with it (`spark_gw::backends::HttpAi`).
//!
//! The key never reaches an app's code or its log: apps ask through the gateway, which adds it.
//! The file is `<state>/ai/keys.json`, 0600, in a folder build steps do not see (`Store::PRIVATE`; `keys.rs`).
//! An account whose owner has not signed in since the console started issuing keys has none: its
//! apps' AI calls are refused (`denied`) with a line in the app's log.

use std::path::Path;

pub const KEY_PREFIX: &str = "unollm_";

/// A key as the console may give it: the prefix, printable ASCII, not too long.
pub fn valid_key(k: &str) -> bool {
    k.starts_with(KEY_PREFIX) && k.len() > KEY_PREFIX.len() && k.len() <= 200 && k.bytes().all(|b| b.is_ascii_graphic())
}

pub struct AiKeys(crate::keys::Keys);

impl AiKeys {
    /// The keys kept in `dir` (a missing or unreadable file: none).
    pub fn open(dir: &Path) -> AiKeys {
        AiKeys(crate::keys::Keys::open(dir, valid_key, "llm_key"))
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
    fn keys_are_kept_across_restarts_and_dropped_when_revoked() {
        let dir = std::env::temp_dir().join(format!("spark-ai-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let k = AiKeys::open(&dir);
        assert_eq!(k.get(7), None);
        k.set(7, Some("unollm_abc")).unwrap();
        assert!(k.set(8, Some("sk-other")).is_err());
        assert_eq!(k.get(8), None);
        let k = AiKeys::open(&dir);
        assert_eq!(k.get(7).as_deref(), Some("unollm_abc"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("keys.json")).unwrap().permissions().mode() & 0o777, 0o600);
        k.set(7, None).unwrap();
        assert_eq!(AiKeys::open(&dir).get(7), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
