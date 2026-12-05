// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Cedar policies of a space (M1_SPEC §4).
//!
//! - principal `User::"<user>"`: the space's `members/<user>` row (if any) plus `id`;
//! - resource `Row::"<table>/<id>"`: the row's fields plus `table` and `id`;
//! - action `Action::"read" | "insert" | "update" | "delete" | "op:<name>"`;
//! - context: `{args}` for ops, `{row}` for insert, `{set}` for update.
//!
//! JSON values are mapped to Cedar: strings, booleans, integers, arrays → sets, objects →
//! records. Cedar has no floats and no null: such values (and keys starting with `__`, Cedar's
//! JSON escapes) are left out, so a policy reading them sees the attribute as absent.

use cedar_policy::{Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet, Request};
use serde_json::{Map, Value, json};
use std::str::FromStr;

/// A compiled policy set.
pub struct Compiled {
    set: PolicySet,
}

impl Compiled {
    /// Parses Cedar text. Empty text is a valid policy that allows nothing.
    pub fn parse(text: &str) -> Result<Compiled, String> {
        let set = PolicySet::from_str(text).map_err(|e| format!("{e:?}").chars().take(2000).collect::<String>())?;
        Ok(Compiled { set })
    }

    /// Whether `principal` may do `action` on the row `table/id`.
    pub fn allows(&self, principal: &Map<String, Value>, action: &str, table: &str, id: &str, row: Option<&Map<String, Value>>, context: Value) -> bool {
        self.decide(principal, action, table, id, row, context).unwrap_or(false)
    }

    fn decide(&self, principal: &Map<String, Value>, action: &str, table: &str, id: &str, row: Option<&Map<String, Value>>, context: Value) -> Result<bool, String> {
        let user = principal.get("id").and_then(Value::as_str).unwrap_or_default();
        let p = uid("User", user)?;
        let r = uid("Row", &format!("{table}/{id}"))?;
        let a = uid("Action", action)?;
        let mut rattrs = row.map(clean_map).unwrap_or_default();
        rattrs.insert("table".into(), json!(table));
        rattrs.insert("id".into(), json!(id));
        let entities = json!([
            {"uid": {"type": "User", "id": user}, "attrs": Value::Object(clean_map(principal)), "parents": []},
            {"uid": {"type": "Row", "id": format!("{table}/{id}")}, "attrs": Value::Object(rattrs), "parents": []},
        ]);
        let entities = Entities::from_json_value(entities, None).map_err(|e| e.to_string())?;
        let context = Context::from_json_value(clean(&context).unwrap_or(json!({})), None).map_err(|e| e.to_string())?;
        let req = Request::new(p, a, r, context, None).map_err(|e| e.to_string())?;
        let resp = Authorizer::new().is_authorized(&req, &self.set, &entities);
        Ok(resp.decision() == Decision::Allow)
    }
}

impl Compiled {
    /// The read rule for every row of this policy for `(principal, action)` (Cedar partial
    /// evaluation; `None`: not representable, use [`Compiled::allows`] per row).
    #[cfg(feature = "predicates")]
    pub fn row_rule(&self, principal: &Map<String, Value>, action: &str) -> Option<uno_guardian_core::RowRule> {
        crate::residual::row_rule(&self.set, principal, action)
    }
}

/// The principal alone as Cedar entities (what partial evaluation gets: the row is unknown).
#[cfg(feature = "predicates")]
pub(crate) fn principal_entities(user: &str, principal: &Map<String, Value>) -> Result<Entities, String> {
    let entities = json!([{"uid": {"type": "User", "id": user}, "attrs": Value::Object(clean_map(principal)), "parents": []}]);
    Entities::from_json_value(entities, None).map_err(|e| e.to_string())
}

fn uid(ty: &str, id: &str) -> Result<EntityUid, String> {
    let t = EntityTypeName::from_str(ty).map_err(|e| e.to_string())?;
    Ok(EntityUid::from_type_name_and_id(t, EntityId::new(id)))
}

fn clean_map(m: &Map<String, Value>) -> Map<String, Value> {
    m.iter().filter(|(k, _)| !k.starts_with("__")).filter_map(|(k, v)| Some((k.clone(), clean(v)?))).collect()
}

/// A JSON value Cedar accepts as an attribute, or `None` to leave it out.
fn clean(v: &Value) -> Option<Value> {
    match v {
        Value::Null => None,
        Value::Bool(_) | Value::String(_) => Some(v.clone()),
        Value::Number(n) => n.as_i64().map(Value::from),
        Value::Array(a) => Some(Value::Array(a.iter().filter_map(clean).collect())),
        Value::Object(m) => Some(Value::Object(clean_map(m))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    const TRACKER: &str = r#"
        permit(principal, action == Action::"read", resource)
          when { resource.table == "tasks" && principal has projects && resource has project && principal.projects.contains(resource.project) };
        permit(principal, action == Action::"read", resource)
          when { principal has role && principal.role == "manager" };
        permit(principal, action == Action::"op:set_status", resource)
          when { (resource has assignee && resource.assignee == principal.id) || (principal has role && principal.role == "manager") };
    "#;

    #[test]
    fn rows_and_ops() {
        let p = Compiled::parse(TRACKER).unwrap();
        let bob = m(json!({"id": "bob", "role": "member", "projects": ["P1"], "score": 1.5, "x": null}));
        let alice = m(json!({"id": "alice", "role": "manager"}));
        let t1 = m(json!({"project": "P1", "assignee": "bob", "status": "todo"}));
        let t2 = m(json!({"project": "P2", "assignee": "alice", "status": "todo"}));
        assert!(p.allows(&bob, "read", "tasks", "T-1", Some(&t1), json!({})));
        assert!(!p.allows(&bob, "read", "tasks", "T-2", Some(&t2), json!({})));
        assert!(p.allows(&alice, "read", "tasks", "T-2", Some(&t2), json!({})));
        assert!(p.allows(&bob, "op:set_status", "tasks", "T-1", Some(&t1), json!({"args": {"task": "T-1", "f": 0.5}})));
        assert!(!p.allows(&bob, "op:set_status", "tasks", "T-2", Some(&t2), json!({"args": {}})));
        assert!(p.allows(&alice, "op:set_status", "tasks", "T-2", Some(&t2), json!({})));
        assert!(!p.allows(&alice, "delete", "tasks", "T-2", Some(&t2), json!({})));
        // A missing row: attributes are only table and id.
        assert!(!p.allows(&bob, "op:set_status", "tasks", "T-9", None, json!({})));
    }

    #[test]
    fn escapes_are_not_entities() {
        let p = Compiled::parse(r#"permit(principal, action, resource) when { resource.owner == principal };"#).unwrap();
        let bob = m(json!({"id": "bob"}));
        let row = m(json!({"owner": {"__entity": {"type": "User", "id": "bob"}}}));
        assert!(!p.allows(&bob, "read", "a", "1", Some(&row), json!({})));
    }

    #[test]
    fn bad_and_empty_policy() {
        assert!(Compiled::parse("permit(principal, action, resource) when { ").is_err());
        let p = Compiled::parse("").unwrap();
        assert!(!p.allows(&m(json!({"id": "a"})), "read", "t", "1", None, json!({})));
    }
}
