// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation space model (strategy/foundation/M1_SPEC.md §2), `no_std` + `alloc`.
//!
//! A space is a hash-chained journal plus the rows it produces. This crate holds the pure parts
//! that both hosts share and that must also run inside a seL4 cell: canonical JSON, journal
//! entries and their hashes, diffs and how they change rows, the invariants mini-language,
//! idempotency fingerprints, chain verification and replay. No I/O, no clock, no policy: the
//! guardian (`uno-guardian`) drives these over its `Store`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod canon;
pub mod invariant;
pub mod journal;
pub mod rows;

pub use canon::{canonical, sha256_hex};
pub use invariant::{Invariant, Violation, json_eq};
pub use journal::{Chain, Change, Entry, GENESIS_PREV, VerifyError, fingerprint, verify_chain, verify_chain_from};
pub use rows::{Row, Rows, apply_change, apply_diff, check_rows, replay};

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Schema of one table: its invariants (source text, parsed on use).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TableSchema {
    #[serde(default)]
    pub invariants: Vec<String>,
}

/// The tables part of a space's schema. Policy and ops belong to the guardian.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Schema {
    #[serde(default)]
    pub tables: BTreeMap<String, TableSchema>,
}

impl Schema {
    /// Parses every invariant of every table; the first bad one is the error.
    pub fn compile(&self) -> Result<BTreeMap<String, Vec<Invariant>>, String> {
        let mut out = BTreeMap::new();
        for (table, t) in &self.tables {
            if !valid_name(table) {
                return Err(alloc::format!("bad table name {table:?}"));
            }
            let mut list = Vec::new();
            for src in &t.invariants {
                list.push(Invariant::parse(src).map_err(|e| alloc::format!("{table}: {e}"))?);
            }
            out.insert(table.clone(), list);
        }
        Ok(out)
    }
}

/// Table names and row ids: 1–128 of `[A-Za-z0-9_.:@-]`. No `/` — it separates store keys.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'@'))
}

/// Space ids: `<app>:<name>`, each part `[a-z0-9_-]`, 1–64 bytes.
pub fn valid_space(s: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty() && p.len() <= 64 && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    };
    match s.split_once(':') {
        Some((app, name)) => part(app) && part(name),
        None => false,
    }
}
