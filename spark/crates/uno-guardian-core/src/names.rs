// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Space names per account (`docs/SPACES_PUBLIC.md`, Creating a space).
//!
//! A space id is one namespace for the whole guardian: `todo:main` made by account A could not be
//! made by account B. Under the gateway's flag (`SPARK_SPACES_FROM_DEPLOY=account`) a space
//! declared in an app's manifest is created under an **internal id** that carries its account,
//! [`scoped_id`]: `todo:main` of account 7 is `todo:_7_main`. The name the app uses stays
//! `todo:main` — in its code, its `ticket` line, its manifest; every account has its own.
//!
//! How a call vouched for account A finds the space it names ([`Guardian::resolve_vouched`]),
//! on every path (host N's `/internal/space/…`, the node's data link and its node-local route):
//!
//! 1. `kv:<n>` and a name already in the internal form (`_<digits>_…`): as it is.
//! 2. A's own internal id, if that space exists.
//! 3. Otherwise the name as it is — the space as before this module. So nothing changes for the
//!    spaces made earlier, and nothing at all while no space has an internal id (the flag off).
//!
//! Only a definition the gateway sends from a deploy with the flag on ([`NAMES_HEADER`] `account`)
//! *creates* under the internal id (unless A already has the space under its plain name: then
//! that one). Owner checks are not changed by any of this: a call still reaches only its own
//! account's spaces (`Guardian::handle_vouched`), so the worst a wrong name can do is miss.
//!
//! [`CREATE_HEADER`] `absent` makes such a definition create-only: an existing space is left as it
//! is (`"created": false`), never redefined — a redeploy does not touch the data or the schema.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::api::{ApiError, Request};
use crate::{Clock, Guardian, OpRunner, Policy, Store, Upstream};

/// `x-uno-space-names: account` — on a vouched definition (`PUT /internal/space/{space}`): create
/// the space under the account's internal id. Sent only by the gateway's deploy under its flag.
pub const NAMES_HEADER: &str = "x-uno-space-names";
/// `x-uno-space-create: absent` — on a vouched definition: create it if it is not there; an
/// existing space is answered `200 {"created": false}` and left as it is.
pub const CREATE_HEADER: &str = "x-uno-space-create";

/// The internal id of `space` (`<kind>:<name>`) for `account`: `<kind>:_<account>_<name>`.
/// `None` if it would not be a valid space id (the name part over 64 bytes) or `space` is not one.
pub fn scoped_id(account: u64, space: &str) -> Option<String> {
    let (kind, name) = space.split_once(':')?;
    let id = format!("{kind}:_{account}_{name}");
    uno_space::valid_space(&id).then_some(id)
}

/// The longest plain name (the part after `:`) that has an internal id for `account`.
pub fn max_name_len(account: u64) -> usize {
    64usize.saturating_sub(format!("_{account}_").len())
}

/// Whether `space`'s name part is in the internal form `_<digits>_<name>`: such a name is an
/// internal id already and is never mapped again.
pub fn is_internal(space: &str) -> bool {
    internal_parts(space).is_some()
}

/// `todo:_7_main` → `(7, "todo:main")`.
pub fn internal_parts(space: &str) -> Option<(u64, String)> {
    let (kind, name) = space.split_once(':')?;
    let rest = name.strip_prefix('_')?;
    let (digits, plain) = rest.split_once('_')?;
    if digits.is_empty() || plain.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let account = digits.parse::<u64>().ok().filter(|&a| a > 0)?;
    Some((account, format!("{kind}:{plain}")))
}

/// What a vouched call names and how it is to be found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Names {
    /// Look up only (query, op, head, or a definition without [`NAMES_HEADER`]).
    Find,
    /// A definition under [`NAMES_HEADER`] `account`: create under the internal id.
    CreateScoped,
}

/// How a vouched call's space is found: [`Names::CreateScoped`] only for a definition (`admin`)
/// that carries [`NAMES_HEADER`] `account`.
pub fn names_of(req: &Request, operation: &str) -> Names {
    if operation == "admin" && req.header(NAMES_HEADER).is_some_and(|v| v.trim() == "account") { Names::CreateScoped } else { Names::Find }
}

/// The headers of the request a vouched call becomes (`/v1/spaces/…` under `authorization`): a
/// definition keeps its [`CREATE_HEADER`].
pub fn vouched_headers(req: &Request, operation: &str, authorization: String) -> Vec<(String, String)> {
    let mut h = vec![("authorization".into(), authorization)];
    if let Some(v) = req.header(CREATE_HEADER).filter(|_| operation == "admin") {
        h.push((CREATE_HEADER.into(), v.trim().into()));
    }
    h
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// The id of the space a call vouched for `account` names (the module's note). `Err`: a
    /// definition under [`Names::CreateScoped`] whose name has no internal id (too long, or
    /// already in the internal form).
    pub fn resolve_vouched(&self, account: u64, space: &str, names: Names) -> Result<String, ApiError> {
        if crate::kv::is_kv_space(space) {
            return Ok(space.into());
        }
        if is_internal(space) {
            if names == Names::CreateScoped {
                return Err(ApiError::bad("bad_request", format!("space {space}: a name of the form _<number>_… is reserved for the data service")));
            }
            return Ok(space.into());
        }
        let scoped = scoped_id(account, space);
        if let Some(id) = &scoped {
            if self.head_raw(id)?.is_some() {
                return Ok(id.clone());
            }
        }
        if names == Names::Find {
            return Ok(space.into());
        }
        // Account A's own space under the plain name (made before the flag): that one, so a
        // manifest naming it adopts it instead of making a second one.
        if self.meta(space)?.and_then(|m| crate::engine::owner_of(space, &m)) == Some(account) {
            return Ok(space.into());
        }
        scoped.ok_or_else(|| {
            ApiError::bad("bad_request", format!("space {space}: the name after ':' is too long for a space of its own account (at most {} bytes)", max_name_len(account)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_ids() {
        assert_eq!(scoped_id(7, "todo:main").as_deref(), Some("todo:_7_main"));
        assert_eq!(internal_parts("todo:_7_main"), Some((7, "todo:main".into())));
        assert_eq!(internal_parts("todo:_7__x"), Some((7, "todo:_x".into())));
        assert!(!is_internal("todo:main"));
        assert!(!is_internal("todo:_main"));
        assert!(!is_internal("todo:_7_"));
        assert!(!is_internal("todo:_0_main"), "account 0 is no account");
        let long = format!("todo:{}", "a".repeat(max_name_len(4294967296)));
        assert!(scoped_id(4294967296, &long).is_some());
        let longer = format!("todo:{}", "a".repeat(max_name_len(4294967296) + 1));
        assert!(scoped_id(4294967296, &longer).is_none());
        assert_eq!(scoped_id(7, "nocolon"), None);
    }
}
