// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Ops registered in a space (M1_SPEC §5): declared `reads`/`writes`, the cell wrapper and the
//! check that a cell's diff stays inside what it declared.
//!
//! Templates: `reads` entries are `table/<id>`, `writes` entries `table/<id>.field` or
//! `table/<id>.*`; `<id>` is a literal id or `{arg}`, the string (or integer) value of `args.arg`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uno_space::{Change, sha256_hex, valid_name};

/// An op as registered (`ops.<name>` of `PUT /v1/spaces/{space}`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpDef {
    #[serde(default)]
    pub reads: Vec<String>,
    #[serde(default)]
    pub writes: Vec<String>,
    pub lang: String,
    /// Source as the author wrote it (`check`/`apply` exports).
    pub code: String,
    /// The Spark function actually run (filled by the guardian at registration).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cell: String,
    /// `sha256:<hex>` of `<lang>\n<cell>`, as Spark's `/v1/run` computes it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code_hash: String,
}

/// Names the builtins take; an op cannot be registered under them.
pub const BUILTINS: [&str; 3] = ["insert", "update", "delete"];

/// Spark's code hash for `/v1/run`: `sha256:` + hex of `<lang>\n<code>`.
pub fn spark_code_hash(lang: &str, code: &str) -> String {
    format!("sha256:{}", sha256_hex(format!("{lang}\n{code}").as_bytes()))
}

/// The Spark function around an op's code. It reads `{args, rows, me}` from the request body,
/// runs `check` (if exported; only `true` passes, a string is the refusal reason) and `apply`,
/// and answers `{ok: true, set}`, `{ok: false, error: "check_failed", message: <reason>}` or
/// `{ok: false, error: "op_failed", message}` (threw, no `apply`, `apply` returned a non-object).
pub fn wrap_js(code: &str) -> String {
    format!(
        r#"{code}
;export default {{
  async fetch(request) {{
    const reply = (v) => new Response(JSON.stringify(v), {{ headers: {{ 'content-type': 'application/json' }} }});
    const failed = (message) => reply({{ ok: false, error: 'op_failed', message: String(message) }});
    let input;
    try {{ input = await request.json(); }} catch (e) {{ return failed('the op input is not JSON'); }}
    const {{ args, rows, me }} = input;
    try {{
      if (typeof check === 'function') {{
        const c = await check({{ args, rows, me }});
        if (c !== true) {{
          const message = typeof c === 'string' ? c : `check returned ${{c === undefined ? 'nothing' : JSON.stringify(c)}}`;
          return reply({{ ok: false, error: 'check_failed', message }});
        }}
      }}
      if (typeof apply !== 'function') return failed('the module exports no apply');
      const set = await apply({{ args, rows, me }});
      if (set === null || typeof set !== 'object' || Array.isArray(set)) return failed('apply must return an object');
      return reply({{ ok: true, set }});
    }} catch (e) {{
      return failed((e && e.message) || e);
    }}
  }},
}};
"#
    )
}

/// Why a cell's `set` was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// Not `{"table/id": {field: value}}`: `422 op_failed`.
    Shape(String),
    /// A field outside `writes`: `422 outside_writes`.
    Outside(String),
}

impl OpDef {
    /// Validates the declaration and fills `cell` and `code_hash`. The names of the builtins and
    /// of the schema entries ([`crate::engine::SCHEMA_OPS`]: their args are the space's `meta`)
    /// are taken.
    pub fn prepare(mut self, name: &str) -> Result<OpDef, String> {
        if !valid_name(name) || BUILTINS.contains(&name) || crate::engine::SCHEMA_OPS.contains(&name) {
            return Err(format!("bad op name {name:?}"));
        }
        if self.lang != "js" {
            return Err(format!("op {name}: lang {:?} is not supported in the demo (only \"js\")", self.lang));
        }
        if self.reads.is_empty() {
            return Err(format!("op {name}: declare at least one read (the first one is the Cedar resource)"));
        }
        for r in &self.reads {
            parse_row_template(r).ok_or_else(|| format!("op {name}: bad read {r:?}, want table/{{arg}}"))?;
        }
        for w in &self.writes {
            let (row, field) = w.rsplit_once('.').ok_or_else(|| format!("op {name}: bad write {w:?}, want table/{{arg}}.field"))?;
            parse_row_template(row).ok_or_else(|| format!("op {name}: bad write {w:?}"))?;
            if field != "*" && !field_ok(field) {
                return Err(format!("op {name}: bad field in write {w:?}"));
            }
        }
        self.cell = wrap_js(&self.code);
        self.code_hash = spark_code_hash(&self.lang, &self.cell);
        Ok(self)
    }

    /// The rows this op reads for `args`, as `(table, id)`.
    pub fn resolve_reads(&self, args: &Value) -> Result<Vec<(String, String)>, String> {
        self.reads.iter().map(|r| resolve(r, args)).collect()
    }

    /// Turns a cell's `set` (`{"table/id": {field: value}}`) into a diff, refusing any address or
    /// field outside `writes`.
    pub fn diff_from_set(&self, args: &Value, set: &Value) -> Result<Vec<Change>, SetError> {
        let Value::Object(set) = set else { return Err(SetError::Shape("apply must return an object".into())) };
        let mut allowed: Vec<(String, String, String)> = Vec::new();
        for w in &self.writes {
            let (row, field) = w.rsplit_once('.').unwrap_or((w, "*"));
            let (t, id) = resolve(row, args).map_err(SetError::Shape)?;
            allowed.push((t, id, field.to_string()));
        }
        let mut diff = Vec::new();
        for (addr, fields) in set {
            let (t, id) = addr
                .split_once('/')
                .filter(|(t, id)| valid_name(t) && valid_name(id))
                .ok_or_else(|| SetError::Shape(format!("apply returned a bad row address {addr:?}")))?;
            let Value::Object(fields) = fields else { return Err(SetError::Shape(format!("{addr}: fields must be an object"))) };
            // The row itself first: a row with no fields is still a write there (it creates it).
            if !allowed.iter().any(|(at, aid, _)| at == t && aid == id) {
                return Err(SetError::Outside(format!("{addr} is not in the op's writes")));
            }
            for f in fields.keys() {
                let ok = allowed.iter().any(|(at, aid, af)| at == t && aid == id && (af == "*" || af == f));
                if !ok {
                    return Err(SetError::Outside(format!("{addr}.{f} is not in the op's writes")));
                }
            }
            diff.push(Change::set(t, id, fields.clone()));
        }
        Ok(diff)
    }
}

fn field_ok(f: &str) -> bool {
    !f.is_empty() && f.len() <= 128 && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `table/{arg}` or `table/literal` → (table, Some(arg) | literal).
fn parse_row_template(t: &str) -> Option<(&str, &str)> {
    let (table, id) = t.split_once('/')?;
    if !valid_name(table) {
        return None;
    }
    let ok = match id.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        Some(arg) => field_ok(arg),
        None => valid_name(id),
    };
    ok.then_some((table, id))
}

fn resolve(template: &str, args: &Value) -> Result<(String, String), String> {
    let (table, id) = parse_row_template(template).ok_or_else(|| format!("bad template {template:?}"))?;
    let id = match id.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        Some(arg) => match args.get(arg) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n.to_string(),
            _ => return Err(format!("args.{arg} is missing or not a string")),
        },
        None => id.to_string(),
    };
    if !valid_name(&id) {
        return Err(format!("bad id {id:?} for {template}"));
    }
    Ok((table.to_string(), id))
}

/// Input of an op cell.
pub fn cell_input(args: &Value, rows: Map<String, Value>, me: &Map<String, Value>) -> Value {
    serde_json::json!({"args": args, "rows": rows, "me": me})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn transfer() -> OpDef {
        OpDef {
            reads: vec!["accounts/{from}".into(), "accounts/{to}".into()],
            writes: vec!["accounts/{from}.balance".into(), "accounts/{to}.balance".into()],
            lang: "js".into(),
            code: "export function apply(){ return {}; }".into(),
            cell: String::new(),
            code_hash: String::new(),
        }
        .prepare("transfer")
        .unwrap()
    }

    #[test]
    fn hash_is_sparks() {
        let op = transfer();
        assert!(op.cell.starts_with("export function apply()"));
        assert!(op.cell.contains("export default"));
        assert_eq!(op.code_hash, format!("sha256:{}", sha256_hex(format!("js\n{}", op.cell).as_bytes())));
    }

    #[test]
    fn reads_resolve_from_args() {
        let op = transfer();
        let r = op.resolve_reads(&json!({"from": "a", "to": "b"})).unwrap();
        assert_eq!(r, vec![("accounts".into(), "a".into()), ("accounts".into(), "b".into())]);
        assert!(op.resolve_reads(&json!({"from": "a"})).is_err());
        assert!(op.resolve_reads(&json!({"from": "../x", "to": "b"})).is_err());
        assert!(op.resolve_reads(&json!({"from": 7, "to": "b"})).is_ok());
    }

    #[test]
    fn writes_only_declared() {
        let op = transfer();
        let args = json!({"from": "a", "to": "b", "amount": 5});
        let d = op.diff_from_set(&args, &json!({"accounts/a": {"balance": 1}, "accounts/b": {"balance": 9}})).unwrap();
        assert_eq!(d.len(), 2);
        for bad in [json!({"accounts/c": {"balance": 1}}), json!({"accounts/a": {"owner": "mallory"}}), json!({"other/a": {"balance": 1}})] {
            assert!(matches!(op.diff_from_set(&args, &bad), Err(SetError::Outside(_))), "{bad}");
        }
        for bad in [json!({"accounts/a": 5}), json!({"bad": {"balance": 1}}), json!([1])] {
            assert!(matches!(op.diff_from_set(&args, &bad), Err(SetError::Shape(_))), "{bad}");
        }
    }

    /// Regression (props `writes_only_what_it_declared`): a row with no fields used to pass the
    /// check (it is per field) and became `set {}` — creating an empty row at any address.
    #[test]
    fn a_row_without_fields_is_still_an_address() {
        let op = transfer();
        let args = json!({"from": "a", "to": "b", "amount": 5});
        for bad in [json!({"accounts/c": {}}), json!({"other/x": {}}), json!({"accounts/a": {"balance": 1}, "members/a": {}})] {
            assert!(matches!(op.diff_from_set(&args, &bad), Err(SetError::Outside(_))), "{bad}");
        }
        // A declared row with nothing to set stays allowed (as before).
        assert_eq!(op.diff_from_set(&args, &json!({"accounts/a": {}})).unwrap().len(), 1);
    }

    #[test]
    fn prepare_rejects() {
        let mut op = transfer();
        op.lang = "python".into();
        assert!(op.clone().prepare("transfer").is_err());
        assert!(transfer().prepare("insert").is_err());
        assert!(transfer().prepare("genesis").is_err());
        assert!(transfer().prepare("schema").is_err());
        let mut op = transfer();
        op.writes = vec!["accounts/{from}".into()];
        assert!(op.prepare("x").is_err());
        let mut op = transfer();
        op.reads.clear();
        assert!(op.prepare("x").is_err());
    }
}
