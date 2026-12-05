// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the Spark gateway vouches for on a `space.*` host call of a cell (M1_SPEC §16 item 4):
//! who calls — the invocation it issued, `{account, app, invocation}` — and the function's
//! **ceiling**, the `ticket` line of its manifest (docs-draft/manifest.md «Ticket strings»;
//! `[fn.<name>] ticket = "read:shop:main, op:shop/mark_paid"`), plus the user's ticket if the
//! request that started the invocation carried one. A call outside the ceiling is refused with
//! the grant that would be needed ([`Ceiling::allows`]).
//!
//! Here in the `no_std` core because two hosts read these headers: `uno-guardian` (host N, the
//! internal entry `/internal/space/…` behind the service token) and the guardian PD on the
//! node, where the same request arrives over the data link (`docs/DATA_LINK.md`) and the broker
//! vouches instead of a token.
//!
//! The service principal is `fn:<account>:<app>`, not `fn:<app>`: two accounts can both name a
//! function `stripe_hook`, and a policy must be able to tell them apart.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::api::{ApiError, Request};

pub const ACCOUNT_HEADER: &str = "x-uno-account";
pub const APP_HEADER: &str = "x-uno-app";
pub const INVOCATION_HEADER: &str = "x-uno-invocation";
pub const CEILING_HEADER: &str = "x-uno-ceiling";
pub const TICKET_HEADER: &str = "x-uno-ticket";

/// One grant of a ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grant {
    /// `read:<space id>` (has a `:`) or `read:<kind>` (spaces `<kind>:*`).
    Read(Target),
    /// `op:<kind or space id>/<operation>`, or `op:<operation>` alone (any space). The builtins
    /// are operations too: `op:tracker/insert`.
    Op(Option<Target>, String),
    /// `space:create:<kind>` (docs-draft manifest.md «Ticket strings»): create spaces of the kind —
    /// `PUT /internal/space/{space}` with the definition, the `admin` operation of the space API.
    /// A space id is accepted too (`space:create:shop:main`: that one space, by hand).
    Create(Target),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Space(String),
    Kind(String),
}

impl Target {
    pub fn parse(s: &str) -> Option<Target> {
        let part = |p: &str| !p.is_empty() && p.len() <= 64 && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if uno_space::valid_space(s) {
            Some(Target::Space(s.into()))
        } else if part(s) {
            Some(Target::Kind(s.into()))
        } else {
            None
        }
    }
    pub fn covers(&self, space: &str) -> bool {
        match self {
            Target::Space(s) => s == space,
            Target::Kind(k) => space.split_once(':').is_some_and(|(a, _)| a == k),
        }
    }
}

/// A function's ceiling: the grants of its manifest's `ticket` line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ceiling(pub Vec<Grant>);

impl Ceiling {
    /// `"read:shop:main, op:shop/mark_paid"`. Grants this model does not know yet (`mail:send`,
    /// `box:exec`, …) are refused rather than ignored: a ceiling must not mean less than it says.
    pub fn parse(s: &str) -> Result<Ceiling, String> {
        let mut out = Vec::new();
        for g in s.split(',').map(str::trim).filter(|g| !g.is_empty()) {
            let bad = || format!("bad grant {g:?}: want read:<space or kind>, op:<kind or space>/<operation> or space:create:<kind>");
            if let Some(t) = g.strip_prefix("read:") {
                out.push(Grant::Read(Target::parse(t).ok_or_else(bad)?));
            } else if let Some(t) = g.strip_prefix("space:create:") {
                out.push(Grant::Create(Target::parse(t).ok_or_else(bad)?));
            } else if let Some(rest) = g.strip_prefix("op:") {
                let (t, op) = match rest.rsplit_once('/') {
                    Some((t, op)) => (Some(Target::parse(t).ok_or_else(bad)?), op),
                    None => (None, rest),
                };
                if !uno_space::valid_name(op) {
                    return Err(bad());
                }
                out.push(Grant::Op(t, op.into()));
            } else {
                return Err(format!("grant {g:?} is not supported here (read:…, op:…, space:create:…)"));
            }
        }
        Ok(Ceiling(out))
    }

    /// Whether the ceiling lets a call do `operation` (`read` | `op` | `admin`, the last being
    /// the space's creation or redefinition) on `space` (`op_name` for an op).
    pub fn allows(&self, operation: &str, space: &str, op_name: Option<&str>) -> bool {
        self.0.iter().any(|g| match (g, operation) {
            (Grant::Read(t), "read") => t.covers(space),
            (Grant::Op(t, name), "op") => op_name == Some(name.as_str()) && t.as_ref().is_none_or(|t| t.covers(space)),
            (Grant::Create(t), "admin") => t.covers(space),
            _ => false,
        })
    }

    /// The grant a refused call would have needed, for the message.
    pub fn needed(operation: &str, space: &str, op_name: Option<&str>) -> String {
        match (operation, op_name) {
            ("op", Some(op)) => format!("op:{}/{op}", space.split(':').next().unwrap_or("")),
            ("admin", _) => format!("space:create:{}", space.split(':').next().unwrap_or("")),
            _ => format!("read:{space}"),
        }
    }
}

/// Who makes a `space.*` call, as the gateway vouches for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub account: u64,
    pub app: String,
    pub invocation: String,
    pub ceiling: Ceiling,
    /// The user's ticket of the request that started the invocation, if any.
    pub ticket: Option<String>,
}

impl Caller {
    /// The service principal (see the module's note).
    pub fn service_user(&self) -> String {
        format!("fn:{}:{}", self.account, self.app)
    }

    pub fn from_headers(req: &Request) -> Result<Caller, ApiError> {
        let bad = |m: &str| ApiError::bad("bad_request", m.to_string());
        let account = req.header(ACCOUNT_HEADER).and_then(|a| a.trim().parse::<u64>().ok()).filter(|&a| a > 0).ok_or_else(|| bad("x-uno-account is required"))?;
        let app = req.header(APP_HEADER).map(str::trim).filter(|a| uno_space::valid_name(a)).ok_or_else(|| bad("x-uno-app is required"))?.to_string();
        let invocation = req.header(INVOCATION_HEADER).map(str::trim).unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(64).collect();
        let ceiling = Ceiling::parse(req.header(CEILING_HEADER).unwrap_or("")).map_err(|e| ApiError::bad("bad_ticket", e))?;
        let ticket = req.header(TICKET_HEADER).map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
        Ok(Caller { account, app, invocation, ceiling, ticket })
    }
}

/// A `space.*` call as it stands in the URL: `/internal/space/{space}/{query|op|head}` →
/// `(space, action, method, operation)`, and the op's name from the body for `op`. The bare
/// `/internal/space/{space}` is the space's definition (`PUT /v1/spaces/{space}`: create or
/// redefine), operation `admin`, which a ceiling grants as `space:create:<kind>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCall {
    pub space: String,
    /// `query`, `op`, `head`, or `""` for the definition (`PUT /v1/spaces/{space}`).
    pub action: &'static str,
    pub method: &'static str,
    /// `read`, `op` or `admin`: what the ceiling and the ticket must grant.
    pub operation: &'static str,
    pub op_name: Option<String>,
}

impl SpaceCall {
    /// `rest` is the path after `/internal/space/`. The body is read for the op's name.
    pub fn parse(rest: &str, body: &[u8]) -> Result<SpaceCall, ApiError> {
        let (seg, action) = rest.split_once('/').unwrap_or((rest, ""));
        let space = crate::api::pct_decode(seg);
        if !uno_space::valid_space(&space) {
            return Err(ApiError::bad("bad_request", format!("bad space {space:?}")));
        }
        let (action, method, operation) = match action {
            "" => ("", "PUT", "admin"),
            "query" => ("query", "POST", "read"),
            "head" => ("head", "GET", "read"),
            "op" => ("op", "POST", "op"),
            _ => return Err(ApiError::new(404, "not_found", format!("no space call {action:?}"))),
        };
        let op_name = if operation == "op" {
            if !crate::api::json_fits(body) {
                return Err(crate::api::json_too_large());
            }
            let body: serde_json::Value = serde_json::from_slice(body).map_err(|e| ApiError::bad("bad_request", format!("the body is not JSON: {e}")))?;
            Some(body.get("op").and_then(serde_json::Value::as_str).ok_or_else(|| ApiError::bad("bad_request", "\"op\" (string) is required"))?.to_string())
        } else {
            None
        };
        Ok(SpaceCall { space, action, method, operation, op_name })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceilings() {
        let c = Ceiling::parse("read:shop:main, op:shop/mark_paid, read:company, op:ping").unwrap();
        assert!(c.allows("read", "shop:main", None));
        assert!(!c.allows("read", "shop:other", None));
        assert!(c.allows("read", "company:acme", None), "a kind covers its spaces");
        assert!(c.allows("op", "shop:x", Some("mark_paid")));
        assert!(!c.allows("op", "shop:x", Some("refund")));
        assert!(!c.allows("op", "bank:main", Some("mark_paid")));
        assert!(c.allows("op", "bank:main", Some("ping")), "op:<name> alone: any space");
        assert!(!c.allows("op", "shop:main", None));
        assert!(!Ceiling::default().allows("read", "shop:main", None), "no ticket line: nothing");
        assert!(Ceiling::parse("mail:send").is_err(), "unknown grants are refused, not dropped");
        assert!(Ceiling::parse("read:Shop:Main").is_err());
        assert!(Ceiling::parse("op:shop/").is_err());
        assert_eq!(Ceiling::parse(" , ").unwrap(), Ceiling::default());
        assert_eq!(Ceiling::needed("op", "shop:main", Some("refund")), "op:shop/refund");
        assert_eq!(Ceiling::needed("read", "shop:main", None), "read:shop:main");
        let c = Ceiling::parse("space:create:shop, read:shop").unwrap();
        assert!(c.allows("admin", "shop:main", None), "space:create:<kind> is the admin operation of the kind's spaces");
        assert!(!c.allows("admin", "bank:main", None));
        assert!(!Ceiling::parse("read:shop:main").unwrap().allows("admin", "shop:main", None), "reading is not creating");
        assert!(Ceiling::parse("space:create:shop:main").unwrap().allows("admin", "shop:main", None), "one space by hand");
        assert!(Ceiling::parse("space:create:").is_err());
        assert_eq!(Ceiling::needed("admin", "shop:main", None), "space:create:shop");
    }

    #[test]
    fn space_calls() {
        let c = SpaceCall::parse("bank%3Amain/op", br#"{"op":"transfer"}"#).unwrap();
        assert_eq!((c.space.as_str(), c.action, c.method, c.operation, c.op_name.as_deref()), ("bank:main", "op", "POST", "op", Some("transfer")));
        let h = SpaceCall::parse("bank:main/head", b"").unwrap();
        assert_eq!((h.action, h.method, h.operation, h.op_name), ("head", "GET", "read", None));
        let d = SpaceCall::parse("bank:main", b"{}").unwrap();
        assert_eq!((d.action, d.method, d.operation, d.op_name), ("", "PUT", "admin", None), "the bare space: its definition");
        assert_eq!(SpaceCall::parse("bank:main/", b"{}").unwrap().operation, "admin");
        assert_eq!(SpaceCall::parse("bank:main/op", b"{}").unwrap_err().status, 400);
        assert_eq!(SpaceCall::parse("bank:main/drop", b"").unwrap_err().status, 404);
        assert_eq!(SpaceCall::parse("/op", b"").unwrap_err().status, 400);
    }
}
