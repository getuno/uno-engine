// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Who may use the preview, and the switches (docs/PREVIEW_RUNBOOK.md, "Tokens" and "Kill switch").
//!
//! One text file, re-read on SIGHUP (`systemctl reload spark-serve`); a file that does not parse
//! is refused as a whole and the previous one stays in force. Lines:
//!
//! ```text
//! # comment
//! token <sha256 of the token, hex> account=<n> [apps=<n>] [plan=free] [label=<text>]
//! disable account <n>
//! disable app <name>
//! disable all
//! ```
//!
//! The file holds only hashes: a token is shown once, when it is made (`spark-serve token`), and
//! is not stored anywhere on the node.

use spark_gw::plan::Plan;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Apps an account may hold when its token line does not say.
pub const DEFAULT_APPS: u32 = 3;
pub const TOKEN_PREFIX: &str = "spk_";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenEntry {
    pub account: u64,
    pub apps: u32,
    pub plan: Plan,
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub struct Access {
    tokens: HashMap<String, TokenEntry>,
    pub disabled_accounts: HashSet<u64>,
    pub disabled_apps: HashSet<String>,
    pub all_disabled: bool,
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// A new token: `spk_` and 40 hex digits (160 random bits).
pub fn new_token() -> String {
    use std::io::Read;
    let mut b = [0u8; 20];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("/dev/urandom");
    format!("{TOKEN_PREFIX}{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

impl Access {
    pub fn parse(text: &str) -> Result<Access, String> {
        let mut a = Access::default();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let bad = |why: String| format!("line {}: {why}", n + 1);
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["token", hash, rest @ ..] => {
                    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(bad("the token's sha256 must be 64 hex digits".into()));
                    }
                    let mut e = TokenEntry { account: 0, apps: DEFAULT_APPS, plan: Plan::Free, label: String::new() };
                    let mut have_account = false;
                    for kv in rest {
                        let (k, v) = kv.split_once('=').ok_or_else(|| bad(format!("{kv:?}: expected key=value")))?;
                        match k {
                            "account" => {
                                e.account = v.parse().ok().filter(|&x| x > 0).ok_or_else(|| bad(format!("account={v:?} is not a positive number")))?;
                                have_account = true;
                            }
                            "apps" => e.apps = v.parse().map_err(|_| bad(format!("apps={v:?} is not a number")))?,
                            "plan" => e.plan = v.parse().map_err(bad)?,
                            "label" => e.label = v.to_string(),
                            _ => return Err(bad(format!("unknown key {k:?}"))),
                        }
                    }
                    if !have_account {
                        return Err(bad("a token line needs account=<n>".into()));
                    }
                    if a.tokens.insert(hash.to_ascii_lowercase(), e).is_some() {
                        return Err(bad("the same token twice".into()));
                    }
                }
                ["disable", "account", id] => {
                    a.disabled_accounts.insert(id.parse().map_err(|_| bad(format!("account {id:?} is not a number")))?);
                }
                ["disable", "app", name] => {
                    a.disabled_apps.insert(name.to_ascii_lowercase());
                }
                ["disable", "all"] => a.all_disabled = true,
                _ => return Err(bad(format!("cannot read {line:?}"))),
            }
        }
        // One account, one plan: a mix would make the limits depend on the token used.
        let mut plans: HashMap<u64, Plan> = HashMap::new();
        for e in a.tokens.values() {
            if let Some(p) = plans.insert(e.account, e.plan) {
                if p != e.plan {
                    return Err(format!("account {} has tokens with different plans", e.account));
                }
            }
        }
        Ok(a)
    }

    pub fn load(path: &Path) -> Result<Access, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Access::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The account behind a bearer token.
    pub fn who(&self, token: &str) -> Option<&TokenEntry> {
        if !token.starts_with(TOKEN_PREFIX) || token.len() > 200 {
            return None;
        }
        self.tokens.get(&sha256_hex(token.as_bytes()))
    }

    /// Apps the account may hold: the largest figure over its tokens.
    pub fn apps_limit(&self, account: u64) -> u32 {
        self.tokens.values().filter(|e| e.account == account).map(|e| e.apps).max().unwrap_or(0)
    }

    /// The account's plan (Free if it has no token any more).
    pub fn plan(&self, account: u64) -> Plan {
        self.tokens.values().find(|e| e.account == account).map(|e| e.plan).unwrap_or(Plan::Free)
    }

    pub fn account_off(&self, account: u64) -> bool {
        self.all_disabled || self.disabled_accounts.contains(&account)
    }

    pub fn app_off(&self, name: &str, account: u64) -> bool {
        self.account_off(account) || self.disabled_apps.contains(name)
    }

    /// Accounts that have a token.
    pub fn accounts(&self) -> impl Iterator<Item = u64> + '_ {
        self.tokens.values().map(|e| e.account)
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_found_by_hash_and_switches_parse() {
        let t = new_token();
        assert!(t.starts_with("spk_") && t.len() == 44);
        let text = format!(
            "# comment\ntoken {} account=7 apps=3 label=alice # trailing\ntoken {} account=8\ndisable account 9\ndisable app Bad-App\n",
            sha256_hex(t.as_bytes()),
            sha256_hex(b"spk_other")
        );
        let a = Access::parse(&text).unwrap();
        assert_eq!(a.who(&t).map(|e| (e.account, e.apps, e.label.as_str())), Some((7, 3, "alice")));
        assert_eq!(a.who("spk_other").map(|e| (e.account, e.apps)), Some((8, DEFAULT_APPS)));
        assert!(a.who("spk_nope").is_none());
        assert!(a.who(&t[4..]).is_none(), "the prefix is part of the token");
        assert!(a.account_off(9) && !a.account_off(7));
        assert!(a.app_off("bad-app", 7) && !a.app_off("good", 7) && a.app_off("good", 9));
        assert_eq!(a.apps_limit(7), 3);
        assert_eq!(a.apps_limit(100), 0);
        assert!(Access::parse("disable all").unwrap().account_off(1));
    }

    #[test]
    fn a_bad_file_is_refused_whole() {
        for bad in [
            "token abc account=1",
            &format!("token {} apps=3", "a".repeat(64)),
            &format!("token {} account=0", "a".repeat(64)),
            &format!("token {} account=1 colour=red", "a".repeat(64)),
            &format!("token {0} account=1\ntoken {0} account=2", "a".repeat(64)),
            &format!("token {} account=1 plan=free\ntoken {} account=1 plan=plus", "a".repeat(64), "b".repeat(64)),
            "disable account x",
            "enable all",
        ] {
            assert!(Access::parse(bad).is_err(), "{bad:?}");
        }
    }
}
