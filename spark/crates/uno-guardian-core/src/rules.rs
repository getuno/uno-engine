// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Row rules: a space's read policy for one `(principal, action)`, reduced to a predicate over a
//! row's fields — the residual of Cedar partial evaluation with the resource unknown, in a small
//! form the core evaluates by itself (`no_std`, no Cedar). A query then costs one rule per
//! request and a cheap interpretation per row, instead of a full Cedar authorization per row.
//!
//! Semantics are Cedar's, exactly, for the subset kept (anything else stays with full Cedar):
//! - values: bool, Long (i64), string, set, record, entity; a row is the resource
//!   `Row::"<table>/<id>"` whose attributes are the row's fields as Cedar sees them (null and
//!   non-integer numbers absent, arrays → sets, objects → records, keys starting with `__` absent)
//!   plus `table` and `id`;
//! - errors: reading a missing attribute, a wrong operand type — the policy *errors* and does not
//!   count (neither a permit nor a forbid), as in Cedar;
//! - `&&` / `||` short-circuit and demand booleans; `==` across types is `false`; `<` etc. on
//!   Longs only; `contains*` on sets; `in` with no entity hierarchy (`a in b` ⇔ `a == b`, or `b`
//!   a set with an equal entity) — the guardian gives Cedar no parents either;
//! - decision: allow ⇔ some permit evaluates to `true` and no forbid does.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A Cedar value of the subset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Val {
    Bool(bool),
    Long(i64),
    Str(String),
    Set(Vec<Val>),
    Record(BTreeMap<String, Val>),
    Entity { ty: String, id: String },
}

/// An expression over the unknown resource (the row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expr {
    Lit(Val),
    /// Always an error (e.g. reading an attribute the known principal does not have).
    Fail,
    /// The row as an entity: `Row::"<table>/<id>"`.
    Resource,
    Attr(Box<Expr>, String),
    Has(Box<Expr>, String),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    If(Box<Expr>, Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Contains(Box<Expr>, Box<Expr>),
    ContainsAll(Box<Expr>, Box<Expr>),
    ContainsAny(Box<Expr>, Box<Expr>),
    IsEmpty(Box<Expr>),
    In(Box<Expr>, Box<Expr>),
    Set(Vec<Expr>),
    Record(Vec<(String, Expr)>),
}

/// A policy set's decision for every row, for one `(principal, action)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowRule {
    /// Conditions of the permits still open (a definitely satisfied one is `Lit(true)`).
    pub permits: Vec<Expr>,
    /// Conditions of the forbids still open.
    pub forbids: Vec<Expr>,
}

/// Evaluation failed: in Cedar the policy errors (it does not count).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalError;

type R = Result<Val, EvalError>;

/// The row being decided.
pub struct RowRef<'a> {
    pub table: &'a str,
    pub id: &'a str,
    pub row: &'a Map<String, Value>,
}

impl RowRef<'_> {
    fn attr(&self, name: &str) -> Option<Val> {
        match name {
            "table" => Some(Val::Str(self.table.into())),
            "id" => Some(Val::Str(self.id.into())),
            _ if name.starts_with("__") => None,
            _ => from_json(self.row.get(name)?),
        }
    }
}

/// A JSON value as the guardian hands it to Cedar (`None`: left out).
pub fn from_json(v: &Value) -> Option<Val> {
    Some(match v {
        Value::Null => return None,
        Value::Bool(b) => Val::Bool(*b),
        Value::Number(n) => Val::Long(n.as_i64()?),
        Value::String(s) => Val::Str(s.clone()),
        Value::Array(a) => Val::Set(a.iter().filter_map(from_json).collect()),
        Value::Object(m) => Val::Record(m.iter().filter(|(k, _)| !k.starts_with("__")).filter_map(|(k, v)| Some((k.clone(), from_json(v)?))).collect()),
    })
}

/// Cedar equality: sets are sets (order and repeats do not matter).
fn val_eq(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::Set(x), Val::Set(y)) => x.iter().all(|e| y.iter().any(|f| val_eq(e, f))) && y.iter().all(|f| x.iter().any(|e| val_eq(e, f))),
        (Val::Record(x), Val::Record(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).is_some_and(|w| val_eq(v, w))),
        _ => a == b,
    }
}

fn bool_of(v: Val) -> Result<bool, EvalError> {
    match v {
        Val::Bool(b) => Ok(b),
        _ => Err(EvalError),
    }
}

fn long_of(v: Val) -> Result<i64, EvalError> {
    match v {
        Val::Long(n) => Ok(n),
        _ => Err(EvalError),
    }
}

fn set_of(v: Val) -> Result<Vec<Val>, EvalError> {
    match v {
        Val::Set(s) => Ok(s),
        _ => Err(EvalError),
    }
}

fn eval(e: &Expr, row: &RowRef<'_>) -> R {
    Ok(match e {
        Expr::Lit(v) => v.clone(),
        Expr::Fail => return Err(EvalError),
        Expr::Resource => Val::Entity { ty: "Row".into(), id: alloc::format!("{}/{}", row.table, row.id) },
        Expr::Attr(base, name) => match &**base {
            // The common case without building the row as a value.
            Expr::Resource => row.attr(name).ok_or(EvalError)?,
            b => match eval(b, row)? {
                Val::Record(mut m) => m.remove(name).ok_or(EvalError)?,
                _ => return Err(EvalError),
            },
        },
        Expr::Has(base, name) => match &**base {
            Expr::Resource => Val::Bool(row.attr(name).is_some()),
            b => match eval(b, row)? {
                Val::Record(m) => Val::Bool(m.contains_key(name)),
                _ => return Err(EvalError),
            },
        },
        Expr::And(a, b) => Val::Bool(bool_of(eval(a, row)?)? && bool_of(eval(b, row)?)?),
        Expr::Or(a, b) => Val::Bool(bool_of(eval(a, row)?)? || bool_of(eval(b, row)?)?),
        Expr::Not(a) => Val::Bool(!bool_of(eval(a, row)?)?),
        Expr::If(c, t, f) => {
            if bool_of(eval(c, row)?)? {
                eval(t, row)?
            } else {
                eval(f, row)?
            }
        }
        Expr::Eq(a, b) => {
            let (x, y) = (eval(a, row)?, eval(b, row)?);
            Val::Bool(val_eq(&x, &y))
        }
        Expr::Lt(a, b) => {
            let x = long_of(eval(a, row)?)?;
            Val::Bool(x < long_of(eval(b, row)?)?)
        }
        Expr::Le(a, b) => {
            let x = long_of(eval(a, row)?)?;
            Val::Bool(x <= long_of(eval(b, row)?)?)
        }
        Expr::Contains(s, x) => {
            let s = set_of(eval(s, row)?)?;
            let x = eval(x, row)?;
            Val::Bool(s.iter().any(|e| val_eq(e, &x)))
        }
        Expr::ContainsAll(s, t) => {
            let s = set_of(eval(s, row)?)?;
            let t = set_of(eval(t, row)?)?;
            Val::Bool(t.iter().all(|x| s.iter().any(|e| val_eq(e, x))))
        }
        Expr::ContainsAny(s, t) => {
            let s = set_of(eval(s, row)?)?;
            let t = set_of(eval(t, row)?)?;
            Val::Bool(t.iter().any(|x| s.iter().any(|e| val_eq(e, x))))
        }
        Expr::IsEmpty(s) => Val::Bool(set_of(eval(s, row)?)?.is_empty()),
        Expr::In(a, b) => {
            let a = eval(a, row)?;
            if !matches!(a, Val::Entity { .. }) {
                return Err(EvalError);
            }
            match eval(b, row)? {
                b @ Val::Entity { .. } => Val::Bool(a == b),
                Val::Set(s) => {
                    let mut hit = false;
                    for e in &s {
                        if !matches!(e, Val::Entity { .. }) {
                            return Err(EvalError);
                        }
                        hit |= *e == a;
                    }
                    Val::Bool(hit)
                }
                _ => return Err(EvalError),
            }
        }
        Expr::Set(items) => Val::Set(items.iter().map(|i| eval(i, row)).collect::<Result<_, _>>()?),
        Expr::Record(fields) => {
            let mut m = BTreeMap::new();
            for (k, v) in fields {
                m.insert(k.clone(), eval(v, row)?);
            }
            Val::Record(m)
        }
    })
}

impl RowRule {
    /// Whether the policy set allows this row.
    pub fn allows(&self, table: &str, id: &str, row: &Map<String, Value>) -> bool {
        let r = RowRef { table, id, row };
        let sat = |e: &Expr| matches!(eval(e, &r), Ok(Val::Bool(true)));
        !self.forbids.iter().any(sat) && self.permits.iter().any(sat)
    }

    /// Rules that allow nothing need no rows looked at.
    pub fn denies_all(&self) -> bool {
        self.permits.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use serde_json::json;

    fn b(e: Expr) -> Box<Expr> {
        Box::new(e)
    }
    fn s(x: &str) -> Expr {
        Expr::Lit(Val::Str(x.into()))
    }
    fn attr(n: &str) -> Expr {
        Expr::Attr(b(Expr::Resource), n.into())
    }

    #[test]
    fn cedar_error_semantics() {
        let row = json!({"owner": "bob", "n": 5, "f": 1.5, "tags": ["a", "b", 3], "x": null, "__entity": {"type": "U"}}).as_object().unwrap().clone();
        let rule = |e: Expr| RowRule { permits: vec![e], forbids: vec![] }.allows("t", "1", &row);
        assert!(rule(Expr::Eq(b(attr("owner")), b(s("bob")))));
        assert!(!rule(Expr::Eq(b(attr("missing")), b(s("bob")))), "missing attribute: error, not a match");
        assert!(rule(Expr::Not(b(Expr::Has(b(Expr::Resource), "f".into())))), "floats are absent");
        assert!(rule(Expr::Not(b(Expr::Has(b(Expr::Resource), "x".into())))), "null is absent");
        assert!(rule(Expr::Not(b(Expr::Has(b(Expr::Resource), "__entity".into())))));
        assert!(rule(Expr::Eq(b(attr("table")), b(s("t")))));
        assert!(!rule(Expr::Eq(b(attr("n")), b(s("5")))), "different types are not equal");
        assert!(!rule(Expr::Lt(b(attr("owner")), b(Expr::Lit(Val::Long(1))))), "type error");
        assert!(rule(Expr::Contains(b(attr("tags")), b(Expr::Lit(Val::Long(3))))));
        // false && <error> is false; <error> || true is an error.
        assert!(rule(Expr::Not(b(Expr::And(b(Expr::Lit(Val::Bool(false))), b(attr("missing")))))));
        assert!(!rule(Expr::Or(b(attr("missing")), b(Expr::Lit(Val::Bool(true))))));
        // A satisfied forbid wins; an erroring forbid does not count.
        let p = Expr::Lit(Val::Bool(true));
        assert!(!RowRule { permits: vec![p.clone()], forbids: vec![Expr::Eq(b(attr("owner")), b(s("bob")))] }.allows("t", "1", &row));
        assert!(RowRule { permits: vec![p], forbids: vec![Expr::Eq(b(attr("missing")), b(s("bob")))] }.allows("t", "1", &row));
        assert!(rule(Expr::Eq(b(Expr::Lit(Val::Set(vec![Val::Long(1), Val::Long(2)]))), b(Expr::Lit(Val::Set(vec![Val::Long(2), Val::Long(1), Val::Long(1)]))))));
        assert!(rule(Expr::In(b(Expr::Resource), b(Expr::Lit(Val::Entity { ty: "Row".into(), id: "t/1".into() })))));
    }
}
