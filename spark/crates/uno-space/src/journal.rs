// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Journal entries and the hash chain (M1_SPEC §2).
//!
//! `hash = sha256(canonical JSON of the entry without "hash")`; entry 0 is `genesis` with
//! `prev` = 64 zeros. Each later entry's `prev` is the hash of the one before it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::canon::{canonical, sha256_hex};

/// `prev` of the genesis entry.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One change of a diff: set fields of a row (creating it if absent) or delete the row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Change {
    /// Table.
    pub t: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub del: Option<bool>,
}

impl Change {
    pub fn set(t: &str, id: &str, set: Map<String, Value>) -> Change {
        Change { t: t.into(), id: id.into(), set: Some(set), del: None }
    }
    pub fn del(t: &str, id: &str) -> Change {
        Change { t: t.into(), id: id.into(), set: None, del: Some(true) }
    }
    pub fn is_del(&self) -> bool {
        self.del == Some(true)
    }
}

/// A journal entry. `args` of `genesis`/`schema` entries carry the space definition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub pos: u64,
    pub prev: String,
    /// Retry id (idempotency key).
    pub id: String,
    pub by: String,
    pub op: String,
    pub args: Value,
    pub diff: Vec<Change>,
    /// Unix milliseconds.
    pub at: u64,
    #[serde(default)]
    pub hash: String,
}

impl Entry {
    /// The canonical text the hash is taken over: the entry without `hash`.
    pub fn hashed_text(&self) -> String {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            m.remove("hash");
        }
        canonical(&v)
    }

    pub fn compute_hash(&self) -> String {
        sha256_hex(self.hashed_text().as_bytes())
    }

    /// Fills `hash` and returns the entry.
    pub fn sealed(mut self) -> Entry {
        self.hash = self.compute_hash();
        self
    }

    /// Canonical JSON of the whole entry (as stored).
    pub fn to_canonical(&self) -> String {
        canonical(&serde_json::to_value(self).unwrap_or(Value::Null))
    }
}

/// The idempotency fingerprint of a request: same `by`, `op` and `args` give the same value.
pub fn fingerprint(by: &str, op: &str, args: &Value) -> String {
    sha256_hex(canonical(&json!({"by": by, "op": op, "args": args})).as_bytes())
}

/// Why a chain failed verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError {
    pub pos: u64,
    pub reason: String,
}

/// Checks positions, `prev` links and hashes of `entries` (from position 0, in order).
/// Returns the head `(pos, hash)`.
pub fn verify_chain<'a, I: IntoIterator<Item = &'a Entry>>(entries: I) -> Result<(u64, String), VerifyError> {
    verify_chain_from(entries, 0, GENESIS_PREV)
}

/// [`verify_chain`] over the tail of a journal: the first entry is at `pos`, its `prev` is `prev`
/// (the hash of the entry before it, no longer held).
pub fn verify_chain_from<'a, I: IntoIterator<Item = &'a Entry>>(entries: I, pos: u64, prev: &str) -> Result<(u64, String), VerifyError> {
    let mut chain = Chain::from(pos, prev);
    for e in entries {
        chain.push(e)?;
    }
    chain.head()
}

/// [`verify_chain_from`] an entry at a time: what a walk over a journal too long to hold keeps
/// (the next position and the last hash), with the same answers.
#[derive(Clone, Debug)]
pub struct Chain {
    next: u64,
    prev: String,
    head: Option<(u64, String)>,
}

impl Chain {
    /// A chain whose first entry is at `pos` and links to `prev`.
    pub fn from(pos: u64, prev: &str) -> Chain {
        Chain { next: pos, prev: String::from(prev), head: None }
    }

    /// Checks the next entry's position, `prev` link and hash.
    pub fn push(&mut self, e: &Entry) -> Result<(), VerifyError> {
        let i = self.next;
        let fail = |reason: String| Err(VerifyError { pos: i, reason });
        if e.pos != i {
            return fail(format!("entry at index {i} says pos {}", e.pos));
        }
        if e.prev != self.prev {
            return fail(String::from("prev does not match the hash of the previous entry"));
        }
        let h = e.compute_hash();
        if h != e.hash {
            return fail(String::from("hash does not match the entry's content"));
        }
        self.prev = h.clone();
        self.head = Some((i, h));
        self.next = i + 1;
        Ok(())
    }

    /// The head `(pos, hash)` of the entries pushed; none: `empty journal`.
    pub fn head(self) -> Result<(u64, String), VerifyError> {
        self.head.ok_or(VerifyError { pos: 0, reason: String::from("empty journal") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn chain() -> Vec<Entry> {
        let g = Entry {
            pos: 0,
            prev: GENESIS_PREV.into(),
            id: "genesis".into(),
            by: "admin".into(),
            op: "genesis".into(),
            args: json!({"tables": {}}),
            diff: vec![],
            at: 1,
            hash: String::new(),
        }
        .sealed();
        let mut set = Map::new();
        set.insert("status".into(), json!("done"));
        let e1 = Entry {
            pos: 1,
            prev: g.hash.clone(),
            id: "x".into(),
            by: "alice".into(),
            op: "set_status".into(),
            args: json!({"task": "T-1"}),
            diff: vec![Change::set("tasks", "T-1", set)],
            at: 2,
            hash: String::new(),
        }
        .sealed();
        vec![g, e1]
    }

    #[test]
    fn hash_is_over_canonical_without_hash() {
        let c = chain();
        assert!(c[1].hashed_text().starts_with(r#"{"args":{"task":"T-1"},"at":2,"by":"alice","diff":[{"id":"T-1","set":{"status":"done"},"t":"tasks"}]"#));
        assert_eq!(c[1].hash, sha256_hex(c[1].hashed_text().as_bytes()));
        // Round trip through stored JSON keeps the hash.
        let back: Entry = serde_json::from_str(&c[1].to_canonical()).unwrap();
        assert_eq!(back.compute_hash(), c[1].hash);
    }

    #[test]
    fn verify_ok_and_tamper() {
        let mut c = chain();
        assert_eq!(verify_chain(&c).unwrap(), (1, c[1].hash.clone()));
        c[1].args = json!({"task": "T-2"});
        let e = verify_chain(&c).unwrap_err();
        assert_eq!(e.pos, 1);
        let mut c = chain();
        c[1].prev = GENESIS_PREV.into();
        c[1] = c[1].clone().sealed();
        assert_eq!(verify_chain(&c).unwrap_err().pos, 1);
        let mut c = chain();
        c.remove(0);
        assert_eq!(verify_chain(&c).unwrap_err().pos, 0);
    }

    #[test]
    fn a_tail_verifies_from_its_anchor() {
        let c = chain();
        assert_eq!(verify_chain_from(&c[1..], 1, &c[0].hash).unwrap(), (1, c[1].hash.clone()));
        assert_eq!(verify_chain_from(&c[1..], 1, GENESIS_PREV).unwrap_err().pos, 1);
        assert_eq!(verify_chain_from(&c[1..], 2, &c[0].hash).unwrap_err().pos, 2);
    }

    #[test]
    fn fingerprint_depends_on_all_three() {
        let a = fingerprint("alice", "op", &json!({"x": 1}));
        assert_eq!(a, fingerprint("alice", "op", &json!({"x": 1})));
        assert_ne!(a, fingerprint("bob", "op", &json!({"x": 1})));
        assert_ne!(a, fingerprint("alice", "op2", &json!({"x": 1})));
        assert_ne!(a, fingerprint("alice", "op", &json!({"x": 2})));
    }
}
