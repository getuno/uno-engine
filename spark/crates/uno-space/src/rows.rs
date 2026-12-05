// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Rows (the "main" view) and how a diff changes them. The journal is the truth; rows are what
//! replaying it gives.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde_json::{Map, Value};

use crate::invariant::{Invariant, Violation};
use crate::journal::{Change, Entry, VerifyError, verify_chain};

pub type Row = Map<String, Value>;
/// All rows of a space: `(table, id)` → row.
pub type Rows = BTreeMap<(String, String), Row>;

/// The row after one change: `set` merges fields into the row (creating it), `del` removes it.
/// Applying the same change twice gives the same row, which roll-forward relies on.
pub fn apply_change(row: Option<Row>, c: &Change) -> Option<Row> {
    if c.is_del() {
        return None;
    }
    let mut row = row.unwrap_or_default();
    if let Some(set) = &c.set {
        for (k, v) in set {
            row.insert(k.clone(), v.clone());
        }
    }
    Some(row)
}

pub fn apply_diff(rows: &mut Rows, diff: &[Change]) {
    for c in diff {
        let key = (c.t.clone(), c.id.clone());
        match apply_change(rows.remove(&key), c) {
            Some(r) => {
                rows.insert(key, r);
            }
            None => {}
        }
    }
}

/// Checks the invariants of every row in `after` (the rows a diff touched, `None` = deleted).
/// `invariants` maps a table to its parsed invariants; tables without any pass.
pub fn check_rows<'a, I>(invariants: &BTreeMap<String, Vec<Invariant>>, after: I) -> Result<(), Violation>
where
    I: IntoIterator<Item = (&'a str, &'a str, Option<&'a Row>)>,
{
    for (table, id, row) in after {
        let (Some(row), Some(list)) = (row, invariants.get(table)) else { continue };
        for inv in list {
            if !inv.holds(row) {
                return Err(Violation { table: table.into(), id: id.into(), invariant: inv.src().into() });
            }
        }
    }
    Ok(())
}

/// Verifies the chain and rebuilds the rows from it.
pub fn replay(entries: &[Entry]) -> Result<Rows, VerifyError> {
    verify_chain(entries)?;
    let mut rows = Rows::new();
    for e in entries {
        apply_diff(&mut rows, &e.diff);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::GENESIS_PREV;
    use alloc::vec;
    use serde_json::json;

    fn m(v: Value) -> Row {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn set_merges_del_removes_and_is_idempotent() {
        let c = Change::set("a", "1", m(json!({"x": 1})));
        let r = apply_change(Some(m(json!({"y": 2}))), &c).unwrap();
        assert_eq!(r, m(json!({"x": 1, "y": 2})));
        assert_eq!(apply_change(Some(r.clone()), &c).unwrap(), r);
        assert_eq!(apply_change(Some(r), &Change::del("a", "1")), None);
    }

    #[test]
    fn invariants_on_touched_rows() {
        let mut inv = BTreeMap::new();
        inv.insert("accounts".into(), vec![Invariant::parse("balance >= 0").unwrap()]);
        let ok = m(json!({"balance": 0}));
        let bad = m(json!({"balance": -5}));
        assert!(check_rows(&inv, [("accounts", "a", Some(&ok)), ("accounts", "b", None)]).is_ok());
        let v = check_rows(&inv, [("accounts", "a", Some(&ok)), ("accounts", "b", Some(&bad))]).unwrap_err();
        assert_eq!((v.id.as_str(), v.invariant.as_str()), ("b", "balance >= 0"));
        assert!(check_rows(&inv, [("other", "b", Some(&bad))]).is_ok());
    }

    #[test]
    fn replay_rebuilds_rows() {
        let g = Entry { pos: 0, prev: GENESIS_PREV.into(), id: "g".into(), by: "a".into(), op: "genesis".into(), args: json!({}), diff: vec![], at: 0, hash: String::new() }.sealed();
        let e1 = Entry { pos: 1, prev: g.hash.clone(), id: "1".into(), by: "a".into(), op: "insert".into(), args: json!({}),
            diff: vec![Change::set("t", "x", m(json!({"v": 1}))), Change::set("t", "y", m(json!({"v": 2})))], at: 0, hash: String::new() }.sealed();
        let e2 = Entry { pos: 2, prev: e1.hash.clone(), id: "2".into(), by: "a".into(), op: "delete".into(), args: json!({}),
            diff: vec![Change::del("t", "x")], at: 0, hash: String::new() }.sealed();
        let rows = replay(&[g, e1, e2]).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[&("t".into(), "y".into())], m(json!({"v": 2})));
    }
}
