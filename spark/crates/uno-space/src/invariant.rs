// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Table invariants, a tiny language checked on every row a diff touches:
//!
//! - `field >= 0`, `>`, `<=`, `<`, `==`, `!=` against a number or a JSON string literal;
//! - `field in [<json literal>, …]`;
//! - `required field` — the field is present and not null.
//!
//! A comparison on a missing (or null) field passes: presence is what `required` is for. A
//! comparison across types (a string against `>= 0`) fails.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
    Ne,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Invariant {
    Compare { field: String, cmp: Cmp, value: Value, src: String },
    In { field: String, values: Vec<Value>, src: String },
    Required { field: String, src: String },
}

/// A failed invariant on one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    pub table: String,
    pub id: String,
    pub invariant: String,
}

fn field_ok(f: &str) -> bool {
    !f.is_empty() && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl Invariant {
    pub fn parse(src: &str) -> Result<Invariant, String> {
        let s = src.trim();
        let src_owned = s.to_string();
        if let Some(rest) = s.strip_prefix("required ") {
            let field = rest.trim();
            if !field_ok(field) {
                return Err(format!("bad field in {src:?}"));
            }
            return Ok(Invariant::Required { field: field.to_string(), src: src_owned });
        }
        let (field, rest) = match s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            Some(i) => (&s[..i], s[i..].trim_start()),
            None => return Err(format!("no operator in {src:?}")),
        };
        if !field_ok(field) {
            return Err(format!("bad field in {src:?}"));
        }
        if let Some(list) = rest.strip_prefix("in").filter(|l| l.starts_with([' ', '['])) {
            let v: Value = serde_json::from_str(list.trim()).map_err(|_| format!("bad list in {src:?}"))?;
            let Value::Array(values) = v else { return Err(format!("bad list in {src:?}")) };
            return Ok(Invariant::In { field: field.to_string(), values, src: src_owned });
        }
        let ops: [(&str, Cmp); 6] =
            [(">=", Cmp::Ge), ("<=", Cmp::Le), ("==", Cmp::Eq), ("!=", Cmp::Ne), (">", Cmp::Gt), ("<", Cmp::Lt)];
        for (tok, cmp) in ops {
            if let Some(lit) = rest.strip_prefix(tok) {
                let value: Value =
                    serde_json::from_str(lit.trim()).map_err(|_| format!("bad literal in {src:?}"))?;
                if !(value.is_number() || value.is_string()) {
                    return Err(format!("literal must be a number or a string in {src:?}"));
                }
                return Ok(Invariant::Compare { field: field.to_string(), cmp, value, src: src_owned });
            }
        }
        Err(format!("unknown operator in {src:?}"))
    }

    pub fn src(&self) -> &str {
        match self {
            Invariant::Compare { src, .. } | Invariant::In { src, .. } | Invariant::Required { src, .. } => src,
        }
    }

    /// Whether `row` satisfies this invariant.
    pub fn holds(&self, row: &Map<String, Value>) -> bool {
        match self {
            Invariant::Required { field, .. } => !matches!(row.get(field), None | Some(Value::Null)),
            Invariant::In { field, values, .. } => match row.get(field) {
                None | Some(Value::Null) => true,
                Some(v) => values.iter().any(|x| json_eq(x, v)),
            },
            Invariant::Compare { field, cmp, value, .. } => match row.get(field) {
                None | Some(Value::Null) => true,
                Some(v) => compare(v, *cmp, value),
            },
        }
    }
}

/// JSON equality with numbers compared by value (`1` == `1.0`).
pub fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        _ => a == b,
    }
}

/// `a <cmp> b` for two numbers or two strings; other pairs only for `==`/`!=`.
pub fn compare(a: &Value, cmp: Cmp, b: &Value) -> bool {
    use core::cmp::Ordering;
    let ord: Option<Ordering> = match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64().zip(y.as_f64()).and_then(|(x, y)| x.partial_cmp(&y)),
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        _ => None,
    };
    match cmp {
        Cmp::Eq => json_eq(a, b),
        Cmp::Ne => !json_eq(a, b),
        Cmp::Ge => matches!(ord, Some(Ordering::Greater | Ordering::Equal)),
        Cmp::Gt => matches!(ord, Some(Ordering::Greater)),
        Cmp::Le => matches!(ord, Some(Ordering::Less | Ordering::Equal)),
        Cmp::Lt => matches!(ord, Some(Ordering::Less)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn parse_and_hold() {
        let ge = Invariant::parse("balance >= 0").unwrap();
        assert!(ge.holds(&row(json!({"balance": 0}))));
        assert!(ge.holds(&row(json!({"balance": 2.5}))));
        assert!(!ge.holds(&row(json!({"balance": -1}))));
        assert!(!ge.holds(&row(json!({"balance": "10"}))), "type mismatch fails");
        assert!(ge.holds(&row(json!({}))), "missing passes");

        let inn = Invariant::parse(r#"status in ["todo","doing","done"]"#).unwrap();
        assert!(inn.holds(&row(json!({"status": "done"}))));
        assert!(!inn.holds(&row(json!({"status": "lol"}))));

        let req = Invariant::parse("required owner").unwrap();
        assert!(req.holds(&row(json!({"owner": "a"}))));
        assert!(!req.holds(&row(json!({"owner": null}))));
        assert!(!req.holds(&row(json!({}))));

        assert!(Invariant::parse(r#"kind != "x""#).unwrap().holds(&row(json!({"kind": "y"}))));
        assert!(!Invariant::parse("n == 1").unwrap().holds(&row(json!({"n": 2}))));
        assert!(Invariant::parse("n == 1").unwrap().holds(&row(json!({"n": 1.0}))));
        assert!(Invariant::parse("n < 10").unwrap().holds(&row(json!({"n": 9}))));
        assert!(!Invariant::parse("n > 10").unwrap().holds(&row(json!({"n": 10}))));
        assert!(Invariant::parse("n <= 10").unwrap().holds(&row(json!({"n": 10}))));
    }

    #[test]
    fn parse_errors() {
        for bad in ["", "balance", "balance ~ 3", "balance >= x", "a.b >= 0", "required ", "s in [1,", "x >= [1]"] {
            assert!(Invariant::parse(bad).is_err(), "{bad:?}");
        }
    }
}
