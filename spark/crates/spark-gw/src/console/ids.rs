// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The one place where the engine's addressing meets the console's (docs/S2_CONSOLE_LINK.md §7).
//!
//! The engine knows a Spark by name and its owner as `account: u64`. The console wants
//! `users.id` (int32) and a numeric `spark_id`. Until the route table arrives from the console the
//! `spark_id` comes from configuration ([`DevDirectory`]). A value that does not fit is an error
//! at deploy, never a truncation: a call billed to `account as i32` would land on somebody else's
//! bill.

use std::collections::HashMap;
use std::fmt;

/// A Spark as the console addresses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConsoleIds {
    /// `users.id`: 1..=i32::MAX.
    pub user_id: i32,
    /// Console's numeric id of the Spark: > 0.
    pub spark_id: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdError {
    /// The engine's account number is not a valid `users.id`.
    AccountOutOfRange(u64),
    /// No `spark_id` is known for this Spark.
    NoSparkId { account: u64, name: String },
    /// The directory holds an id the console cannot have issued.
    BadSparkId { name: String, spark_id: i64 },
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdError::AccountOutOfRange(a) => write!(f, "account {a} is not a console user id (1..={})", i32::MAX),
            IdError::NoSparkId { account, name } => write!(f, "no console spark_id is configured for Spark {name:?} of account {account}"),
            IdError::BadSparkId { name, spark_id } => write!(f, "spark_id {spark_id} of Spark {name:?} is not a console id (must be > 0)"),
        }
    }
}

/// `account: u64` → `users.id`. Checked, never `as`.
pub fn user_id(account: u64) -> Result<i32, IdError> {
    match i32::try_from(account) {
        Ok(id) if id > 0 => Ok(id),
        _ => Err(IdError::AccountOutOfRange(account)),
    }
}

/// Where the gateway learns a Spark's console id. The route table pushed by the console will
/// implement this; today it is a table from configuration.
pub trait Directory: Send + Sync {
    fn spark_id(&self, account: u64, name: &str) -> Option<i64>;
}

/// Both halves of the address, or the reason the Spark cannot be served through the console.
pub fn resolve(dir: &dyn Directory, account: u64, name: &str) -> Result<ConsoleIds, IdError> {
    let user_id = user_id(account)?;
    let spark_id = dir.spark_id(account, name).ok_or_else(|| IdError::NoSparkId { account, name: name.to_string() })?;
    if spark_id <= 0 {
        return Err(IdError::BadSparkId { name: name.to_string(), spark_id });
    }
    Ok(ConsoleIds { user_id, spark_id })
}

/// Dev table `name → spark_id` (`SPARK_GW_SPARK_IDS=hello=17,shop=18`). Spark names are unique on
/// a gateway, so the account is not part of the key.
#[derive(Clone, Debug, Default)]
pub struct DevDirectory {
    by_name: HashMap<String, i64>,
}

impl DevDirectory {
    pub fn new(pairs: impl IntoIterator<Item = (String, i64)>) -> DevDirectory {
        DevDirectory { by_name: pairs.into_iter().collect() }
    }

    /// `name=id,name=id`. Every malformed or repeated entry is an error: a silently dropped entry
    /// would surface later as a Spark that cannot be deployed.
    pub fn parse(spec: &str) -> Result<DevDirectory, String> {
        let mut by_name = HashMap::new();
        let mut ids = HashMap::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, id) = part.split_once('=').ok_or_else(|| format!("{part:?}: expected name=spark_id"))?;
            let (name, id) = (name.trim(), id.trim());
            let n: i64 = id.parse().map_err(|_| format!("{part:?}: spark_id {id:?} is not a 64-bit integer"))?;
            if name.is_empty() || n <= 0 {
                return Err(format!("{part:?}: the name must be non-empty and the spark_id > 0"));
            }
            if by_name.insert(name.to_string(), n).is_some() {
                return Err(format!("Spark {name:?} is listed twice"));
            }
            if let Some(other) = ids.insert(n, name.to_string()) {
                return Err(format!("spark_id {n} is given to both {other:?} and {name:?}"));
            }
        }
        Ok(DevDirectory { by_name })
    }
}

impl Directory for DevDirectory {
    fn spark_id(&self, _account: u64, name: &str) -> Option<i64> {
        self.by_name.get(name).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_narrowing_is_checked_not_truncated() {
        assert_eq!(user_id(1), Ok(1));
        assert_eq!(user_id(i32::MAX as u64), Ok(i32::MAX));
        for bad in [0u64, i32::MAX as u64 + 1, u32::MAX as u64, (1 << 32) + 85, u64::MAX] {
            assert_eq!(user_id(bad), Err(IdError::AccountOutOfRange(bad)), "{bad}");
        }
        // The value an `as i32` cast would have produced for (1 << 32) + 85 is 85: another customer.
        assert_eq!(((1u64 << 32) + 85) as i32, 85);
    }

    #[test]
    fn resolve_needs_both_halves() {
        let dir = DevDirectory::parse("hello=17, shop = 18").unwrap();
        assert_eq!(resolve(&dir, 85, "hello"), Ok(ConsoleIds { user_id: 85, spark_id: 17 }));
        assert_eq!(resolve(&dir, 85, "shop"), Ok(ConsoleIds { user_id: 85, spark_id: 18 }));
        assert!(matches!(resolve(&dir, 85, "other"), Err(IdError::NoSparkId { .. })));
        assert!(matches!(resolve(&dir, 1 << 40, "hello"), Err(IdError::AccountOutOfRange(_))));
        let bad = DevDirectory::new([("neg".to_string(), -5)]);
        assert!(matches!(resolve(&bad, 85, "neg"), Err(IdError::BadSparkId { .. })));
    }

    #[test]
    fn dev_table_refuses_malformed_entries() {
        for bad in ["hello", "hello=", "=5", "hello=x", "hello=0", "hello=-1", "a=1,a=2", "a=1,b=1", "a=99999999999999999999"] {
            assert!(DevDirectory::parse(bad).is_err(), "{bad:?}");
        }
        assert!(DevDirectory::parse("").unwrap().by_name.is_empty());
        assert_eq!(DevDirectory::parse("a=9223372036854775807").unwrap().spark_id(1, "a"), Some(i64::MAX));
    }
}
