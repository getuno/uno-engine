// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Cedar partial evaluation → [`RowRule`] (feature `predicates`): the space's policy with the
//! principal, action and (empty) context known and the resource unknown (`Row`), its residual
//! policies read back from Cedar's JSON policy form (EST) into the core's small expression form.
//! Anything outside that form (`like`, `is`, tags, arithmetic, extension values, scope
//! constraints left in a residual, attributes of entities other than the row) → `None`: the
//! caller keeps full Cedar for this `(principal, action)`.
//!
//! Folding is only what Cedar itself does without evaluating: `l && x` is `l` when `l` can only
//! be `false` or an error (`false`, `y && false`, …), `l || x` is `l` when `l` can only be `true`
//! or an error (`x` is dead code there and may hold anything).

use std::str::FromStr;

use cedar_policy::{Authorizer, Context, EntityTypeName, EntityUid, PolicySet, RequestBuilder};
use serde_json::{Map, Value};
use uno_guardian_core::rules::{Expr, RowRule, Val};

use crate::cedar::principal_entities;

/// The rule for `(principal, action)` over `set`, or `None` if it is not representable.
pub fn row_rule(set: &PolicySet, principal: &Map<String, Value>, action: &str) -> Option<RowRule> {
    let user = principal.get("id").and_then(Value::as_str).unwrap_or_default();
    let p = EntityUid::from_type_name_and_id(EntityTypeName::from_str("User").ok()?, cedar_policy::EntityId::new(user));
    let a = EntityUid::from_type_name_and_id(EntityTypeName::from_str("Action").ok()?, cedar_policy::EntityId::new(action));
    let entities = principal_entities(user, principal).ok()?;
    let req = RequestBuilder::default()
        .principal(p)
        .action(a)
        .unknown_resource_with_type(EntityTypeName::from_str("Row").ok()?)
        .context(Context::empty())
        .build();
    let r = Authorizer::new().is_authorized_partial(&req, set, &entities);
    let cx = Cx { user, principal };
    let errored: Vec<String> = r.definitely_errored().map(|id| id.to_string()).collect();
    let mut rule = RowRule { permits: Vec::new(), forbids: Vec::new() };
    // Cedar hands residuals out in hash order, which differs between builds (native vs the wasm
    // module): order them by policy id so the same policies always give the same rule.
    let mut residuals: Vec<_> = r.all_residuals().collect();
    residuals.sort_by_key(|pol| pol.id().to_string());
    for pol in residuals {
        if errored.contains(&pol.id().to_string()) {
            continue; // an erroring policy never counts
        }
        let est = pol.to_json().ok()?;
        let cond = policy_condition(&est, &cx)?;
        if cond == Expr::Lit(Val::Bool(false)) {
            continue;
        }
        match est.get("effect")?.as_str()? {
            "permit" => rule.permits.push(cond),
            "forbid" => rule.forbids.push(cond),
            _ => return None,
        }
    }
    Some(rule)
}

fn policy_condition(est: &Value, cx: &Cx<'_>) -> Option<Expr> {
    for scope in ["principal", "action", "resource"] {
        if est.get(scope)?.get("op")?.as_str()? != "All" {
            return None;
        }
    }
    let mut cond: Option<Expr> = None;
    for c in est.get("conditions")?.as_array()? {
        let body = expr(c.get("body")?, cx)?;
        let body = match c.get("kind")?.as_str()? {
            "when" => body,
            "unless" => Expr::Not(Box::new(body)),
            _ => return None,
        };
        cond = Some(match cond {
            None => body,
            Some(Expr::Lit(Val::Bool(false))) => Expr::Lit(Val::Bool(false)),
            Some(prev) => Expr::And(Box::new(prev), Box::new(body)),
        });
    }
    Some(cond.unwrap_or(Expr::Lit(Val::Bool(true))))
}

fn value(v: &Value) -> Option<Val> {
    Some(match v {
        Value::Bool(b) => Val::Bool(*b),
        Value::Number(n) => Val::Long(n.as_i64()?),
        Value::String(s) => Val::Str(s.clone()),
        Value::Array(a) => Val::Set(a.iter().map(value).collect::<Option<_>>()?),
        Value::Object(m) => {
            if let Some(e) = m.get("__entity") {
                return Some(Val::Entity { ty: e.get("type")?.as_str()?.into(), id: e.get("id")?.as_str()?.into() });
            }
            if m.contains_key("__extn") {
                return None;
            }
            Val::Record(m.iter().map(|(k, v)| Some((k.clone(), value(v)?))).collect::<Option<_>>()?)
        }
        Value::Null => return None,
    })
}

fn bx(e: Expr) -> Box<Expr> {
    Box::new(e)
}

/// What is known: the principal (in the entity store with exactly these attributes).
struct Cx<'a> {
    user: &'a str,
    principal: &'a Map<String, Value>,
}

impl Cx<'_> {
    fn is_principal(&self, v: &Value) -> bool {
        v.get("Var").and_then(Value::as_str) == Some("principal")
            || v.get("Value").and_then(|x| x.get("__entity")).is_some_and(|e| e.get("type").and_then(Value::as_str) == Some("User") && e.get("id").and_then(Value::as_str) == Some(self.user))
    }
    /// The principal's attribute as Cedar has it (`id` included), if any.
    fn attr(&self, name: &str) -> Option<Val> {
        if name.starts_with("__") {
            return None;
        }
        uno_guardian_core::rules::from_json(self.principal.get(name)?)
    }
}

fn pair(v: &Value, cx: &Cx<'_>) -> Option<(Expr, Expr)> {
    Some((expr(v.get("left")?, cx)?, expr(v.get("right")?, cx)?))
}

/// Bases whose attributes the core can read: the row and records (never another entity).
fn record_like(e: &Expr) -> bool {
    match e {
        Expr::Resource | Expr::Record(_) | Expr::Lit(Val::Record(_)) => true,
        Expr::Attr(b, _) => record_like(b),
        _ => false,
    }
}

/// Evaluates to `false` or an error, never `true`.
fn never_true(e: &Expr) -> bool {
    match e {
        Expr::Lit(Val::Bool(false)) => true,
        Expr::And(a, b) => never_true(a) || never_true(b),
        _ => false,
    }
}

/// Evaluates to `true` or an error, never `false`.
fn never_false(e: &Expr) -> bool {
    match e {
        Expr::Lit(Val::Bool(true)) => true,
        Expr::Or(a, b) => never_false(a) || never_false(b),
        _ => false,
    }
}

fn expr(v: &Value, cx: &Cx<'_>) -> Option<Expr> {
    let (op, a) = v.as_object().filter(|m| m.len() == 1)?.iter().next()?;
    Some(match op.as_str() {
        "Value" => Expr::Lit(value(a)?),
        "Var" if a.as_str() == Some("resource") => Expr::Resource,
        "Var" if a.as_str() == Some("principal") => Expr::Lit(Val::Entity { ty: "User".into(), id: cx.user.into() }),
        // The known principal's attributes: its value, a missing one an error (`.`) / false (`has`).
        "." | "has" if cx.is_principal(a.get("left")?) => {
            let found = cx.attr(a.get("attr")?.as_str()?);
            match (op.as_str(), found) {
                (".", Some(v)) => Expr::Lit(v),
                (".", None) => Expr::Fail,
                (_, f) => Expr::Lit(Val::Bool(f.is_some())),
            }
        }
        "unknown" if a.as_array().is_some_and(|x| x.len() == 1 && x[0].get("Value").and_then(Value::as_str) == Some("resource")) => Expr::Resource,
        "." | "has" => {
            let base = expr(a.get("left")?, cx)?;
            if !record_like(&base) {
                return None;
            }
            let attr = a.get("attr")?.as_str()?.to_string();
            if op == "." { Expr::Attr(bx(base), attr) } else { Expr::Has(bx(base), attr) }
        }
        // Cedar never evaluates the right side when the left decides: a left that can only be
        // false (or an error) makes `l && r` exactly `l`; likewise `l || r` with a left that can
        // only be true (or an error). The right side may be anything then (partial evaluation
        // leaves such dead code unreduced, with `principal` still in it).
        "&&" => match expr(a.get("left")?, cx)? {
            l if never_true(&l) => l,
            l => Expr::And(bx(l), bx(expr(a.get("right")?, cx)?)),
        },
        "||" => match expr(a.get("left")?, cx)? {
            l if never_false(&l) => l,
            l => Expr::Or(bx(l), bx(expr(a.get("right")?, cx)?)),
        },
        "!" => Expr::Not(bx(expr(a.get("arg")?, cx)?)),
        "isEmpty" => Expr::IsEmpty(bx(expr(a.get("arg")?, cx)?)),
        "==" | "!=" | "<" | "<=" | ">" | ">=" | "contains" | "containsAll" | "containsAny" | "in" => {
            let (l, r) = pair(a, cx)?;
            let (l, r) = (bx(l), bx(r));
            match op.as_str() {
                "==" => Expr::Eq(l, r),
                "!=" => Expr::Not(bx(Expr::Eq(l, r))),
                "<" => Expr::Lt(l, r),
                "<=" => Expr::Le(l, r),
                ">" => Expr::Lt(r, l),
                ">=" => Expr::Le(r, l),
                "contains" => Expr::Contains(l, r),
                "containsAll" => Expr::ContainsAll(l, r),
                "containsAny" => Expr::ContainsAny(l, r),
                _ => Expr::In(l, r),
            }
        }
        "if-then-else" => Expr::If(bx(expr(a.get("if")?, cx)?), bx(expr(a.get("then")?, cx)?), bx(expr(a.get("else")?, cx)?)),
        "Set" => Expr::Set(a.as_array()?.iter().map(|x| expr(x, cx)).collect::<Option<_>>()?),
        "Record" => Expr::Record(a.as_object()?.iter().map(|(k, v)| Some((k.clone(), expr(v, cx)?))).collect::<Option<_>>()?),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cedar::Compiled;
    use serde_json::json;

    /// xorshift64*: deterministic, no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[(self.next() % xs.len() as u64) as usize]
        }
        fn chance(&mut self, pct: u64) -> bool {
            self.next() % 100 < pct
        }
    }

    const SYNTH: &[(&str, &str)] = &[
        ("forbid-unless", r#"
            permit(principal, action == Action::"read", resource) when { resource has status && resource.status != "secret" };
            forbid(principal, action, resource) when { resource has owner && resource.owner == "mallory" } unless { principal has role && principal.role == "manager" };
        "#),
        ("numbers-sets", r#"
            permit(principal, action == Action::"read", resource) when { resource has n && resource.n >= 3 && resource.n < 100 };
            permit(principal, action, resource) when { resource has tags && resource.tags.containsAny(["red", "blue"]) && !resource.tags.isEmpty() };
            permit(principal, action, resource) when { resource has tags && resource.tags.containsAll([1, 2]) };
            forbid(principal, action == Action::"update", resource) when { resource.n > 10 };
        "#),
        ("if-records-in", r#"
            permit(principal, action == Action::"read", resource) when { if principal has level then (resource has meta && resource.meta has lvl && resource.meta.lvl <= principal.level) else false };
            permit(principal, action, resource) when { resource in [Row::"tasks/T-1", Row::"accounts/alice"] || resource == Row::"members/bob" };
            permit(principal, action, resource) when { resource.assignee == principal.id || resource.owner == principal };
            permit(principal, action, resource) when { {a: resource.table} == {a: "tasks"} && [resource.project, "P9"].contains("P1") };
        "#),
        ("errors", r#"
            permit(principal, action, resource) when { resource.missing_attr || true };
            permit(principal, action, resource) when { context has q };
            permit(principal, action == Action::"read", resource) when { resource.status == "done" && principal.projects.contains(resource.project) };
            forbid(principal, action, resource) when { resource.n == "x" || resource.flag };
        "#),
        ("like-falls-back", r#"
            permit(principal, action, resource) when { resource has title && resource.title like "Fix*" };
        "#),
        ("admin-and-nothing", r#"
            permit(principal == User::"admin", action, resource);
            forbid(principal, action, resource) when { principal has banned && principal.banned };
        "#),
    ];

    fn principal(r: &mut Rng) -> Map<String, Value> {
        let mut p = Map::new();
        p.insert("id".into(), json!(r.pick(&["alice", "bob", "carol", "admin", "mallory", ""])));
        if r.chance(70) {
            p.insert("role".into(), r.pick(&[json!("manager"), json!("member"), json!(5), json!(null)]).clone());
        }
        if r.chance(70) {
            let all = ["P1", "P2", "P3"];
            let v: Vec<Value> = all.iter().filter(|_| r.chance(50)).map(|x| json!(x)).collect();
            p.insert("projects".into(), if r.chance(10) { json!("P1") } else { Value::Array(v) });
        }
        if r.chance(40) {
            p.insert("level".into(), r.pick(&[json!(1), json!(3), json!(7), json!("high"), json!(2.5)]).clone());
        }
        if r.chance(20) {
            p.insert("banned".into(), r.pick(&[json!(true), json!(false), json!("yes")]).clone());
        }
        p
    }

    fn row(r: &mut Rng) -> Map<String, Value> {
        let mut m = Map::new();
        let mut maybe = |r: &mut Rng, k: &str, vals: &[Value]| {
            if r.chance(65) {
                m.insert(k.into(), r.pick(vals).clone());
            }
        };
        maybe(r, "project", &[json!("P1"), json!("P2"), json!("P3"), json!(1), json!(null)]);
        maybe(r, "assignee", &[json!("alice"), json!("bob"), json!("carol"), json!(true)]);
        maybe(r, "owner", &[json!("alice"), json!("bob"), json!("mallory"), json!({"__entity": {"type": "User", "id": "bob"}})]);
        maybe(r, "status", &[json!("todo"), json!("doing"), json!("done"), json!("secret"), json!(0)]);
        maybe(r, "n", &[json!(0), json!(3), json!(11), json!(99), json!(100), json!(-7), json!(2.5), json!("x"), json!(i64::MAX)]);
        maybe(r, "tags", &[json!(["red"]), json!([]), json!([1, 2, 3]), json!(["blue", 1]), json!("red"), json!([null, "red"])]);
        maybe(r, "meta", &[json!({"lvl": 2}), json!({"lvl": 9}), json!({"lvl": "2"}), json!({}), json!({"__x": 1, "lvl": 3}), json!(7)]);
        maybe(r, "title", &[json!("Fix login"), json!("Plan"), json!(3)]);
        maybe(r, "flag", &[json!(true), json!(false), json!("t")]);
        if r.chance(5) {
            m.insert("table".into(), json!("spoofed"));
        }
        if r.chance(5) {
            m.insert("__entity".into(), json!({"type": "Row", "id": "x"}));
        }
        m
    }

    /// ≥ 10k (policy, principal, action, row) cases: the rule's answer = full Cedar's.
    #[test]
    fn rules_agree_with_full_cedar() {
        let mut policies: Vec<(&str, String)> = vec![
            ("tracker", include_str!("../../../foundation/demo/tracker/tracker.cedar").into()),
            ("bank", include_str!("../../../foundation/demo/bank/bank.cedar").into()),
        ];
        policies.extend(SYNTH.iter().map(|(n, t)| (*n, t.to_string())));
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        let (mut cases, mut by_rule, mut representable, mut fallback_rules) = (0u64, 0u64, 0u64, Vec::new());
        for (name, text) in &policies {
            let c = Compiled::parse(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            for _ in 0..60 {
                let p = principal(&mut r);
                for action in ["read", "update", "op:set_status"] {
                    let rule = c.row_rule(&p, action);
                    if rule.is_none() {
                        fallback_rules.push(*name);
                    }
                    for _ in 0..40 {
                        let table = *r.pick(&["tasks", "accounts", "members", "other"]);
                        let id = *r.pick(&["T-1", "alice", "bob", "x"]);
                        let row = row(&mut r);
                        let want = c.allows(&p, action, table, id, Some(&row), json!({}));
                        if let Some(rule) = &rule {
                            let got = rule.allows(table, id, &row);
                            assert_eq!(got, want, "{name} {action} principal {p:?} row {table}/{id} {row:?}\nrule {rule:?}");
                            by_rule += 1;
                        }
                        cases += 1;
                        representable += u64::from(*name != "like-falls-back");
                    }
                }
            }
        }
        fallback_rules.sort();
        fallback_rules.dedup();
        println!("{cases} cases, {by_rule} decided by rules; full Cedar kept for: {fallback_rules:?}");
        assert!(by_rule >= 10_000, "{by_rule}");
        assert_eq!(fallback_rules, vec!["like-falls-back"], "only the policy with `like` falls back");
        assert_eq!(by_rule, representable, "every case of a representable policy is decided by its rule");
    }
}
