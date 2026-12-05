// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Owners for the spaces made before owners were recorded ([`Meta::owner`]).
//!
//! Since 10.11 a function reaches only its own account's spaces, so a space with no owning
//! account is reached by no function. This is the one-time assignment, the guardian's half:
//!
//! - `GET /internal/owners[?after=<space>&limit=<n>]` — a dry run: the spaces with no owner and
//!   what the guardian itself knows of them — who created each (its `genesis` entry's `by`: a
//!   function's is `fn:<account>:<app>`), the accounts whose functions wrote to it and the other
//!   principals that wrote to it (the entries still held). Nothing is written. One page reads at
//!   most [`OWNERS_PAGE`] spaces and about [`OWNERS_ENTRIES`] journal entries, then says where to
//!   go on (`next`): on the node the call holds the PD's data loop, so it stays short.
//! - `POST /internal/owners` `{"space": "<id>", "owner": <account>, "by": "<who>"}` — records the
//!   owner of an ownerless space, **exactly once**: a space that has one keeps it (`409
//!   owner_set` if another account is asked for; the same one → `200` with `"already": true`, so
//!   a run can be repeated). The record is a `schema` entry of the space's journal (`by` = who
//!   asked, the definition unchanged but for `owner`) — the audit trail, carried by copies,
//!   replay and `verify` like any definition.
//!
//! Served on the internal entries only: host N's behind the gateway's service token
//! (`uno-guardian` `internal.rs`), the node's over the data link — the gateway's authenticated
//! line (`uno-guardian-link`) — never over a cell's route. The other half, which account to name,
//! is the gateway's: it knows which account's apps use a space ([`propose`]; `spark-serve owners`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{ApiError, Request, Response};
use crate::engine::{Draft, IdRecord, Meta, Step};
use crate::vouch::Ceiling;
use crate::{Clock, Guardian, OpRunner, Policy, Store, Upstream};

pub const OWNERS_PATH: &str = "/internal/owners";
/// Spaces listed per page by default, and at most.
pub const OWNERS_PAGE: usize = 50;
/// Journal entries read per page, about: a page ends after the space that passes it (one space
/// is always read whole, its window bounds it).
pub const OWNERS_ENTRIES: u64 = 10_000;
/// Principals other than functions kept per space in [`Ownerless::others`].
const OTHERS_MAX: usize = 8;

/// `by` of an assignment: who asks, as the journal takes it (1–128 of `[A-Za-z0-9_.:@-]`).
pub fn valid_by(by: &str) -> bool {
    uno_space::valid_name(by)
}

/// A space with no owning account, and what its journal says about who made and used it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ownerless {
    pub space: String,
    /// The head's position (`None`: a space whose definition was written and nothing else yet).
    pub pos: Option<u64>,
    /// The `genesis` entry's `by`, if the entry is still held (history beyond the window is
    /// moved out, docs/M6_LITE.md).
    pub created_by: Option<String>,
    /// The account of the function that created it (`created_by` = `fn:<account>:<app>`).
    pub creator: Option<u64>,
    /// The accounts whose functions wrote entries still held, in order.
    pub writers: Vec<u64>,
    /// Other principals (a user's or an admin's ticket on the public API) that wrote entries still
    /// held, at most a few: a space someone else wrote to is no function's alone.
    #[serde(default)]
    pub others: Vec<String>,
    /// The first entry still held (0: the whole journal was read).
    pub from: u64,
}

/// The account of a function's principal `fn:<account>:<app>` (service and vouch tickets).
pub fn fn_account(by: &str) -> Option<u64> {
    by.strip_prefix("fn:")?.split_once(':')?.0.parse().ok().filter(|&a| a > 0)
}

/// The outcome of [`Guardian::assign_owner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assigned {
    pub pos: u64,
    pub hash: String,
    /// The space already had this owner: nothing was written.
    pub already: bool,
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// The spaces in the store, in order.
    pub fn space_ids(&self) -> Result<Vec<String>, ApiError> {
        // One seek each: after `s/X/…` comes `s/X0` (`0` is the byte after `/`).
        let mut spaces: Vec<String> = Vec::new();
        let mut from = String::from("s/");
        while let Some(k) = self.store.next_key(&from)? {
            let Some(rest) = k.strip_prefix("s/") else { break };
            let s = rest.split('/').next().unwrap_or(rest);
            if rest.len() > s.len() {
                spaces.push(s.to_string());
            }
            from = format!("s/{s}0");
        }
        Ok(spaces)
    }

    /// The ownerless spaces after `after` (`""`: from the first), at most `limit`, and the last
    /// one listed if there may be more. A KV space is its account's by its id: never listed.
    pub fn ownerless(&self, after: &str, limit: usize) -> Result<(Vec<Ownerless>, Option<String>), ApiError> {
        let mut out = Vec::new();
        let mut read = 0u64;
        for space in self.space_ids()?.into_iter().filter(|s| s.as_str() > after) {
            if crate::kv::is_kv_space(&space) {
                continue;
            }
            let Some(meta) = self.meta(&space)? else { continue };
            if crate::engine::owner_of(&space, &meta).is_some() {
                continue;
            }
            if out.len() == limit || read >= OWNERS_ENTRIES {
                let next = out.last().map(|o: &Ownerless| o.space.clone());
                return Ok((out, next));
            }
            let o = self.what_journal_says(&space)?;
            read += o.pos.map_or(0, |h| (h + 1).saturating_sub(o.from));
            out.push(o);
        }
        Ok((out, None))
    }

    fn what_journal_says(&self, space: &str) -> Result<Ownerless, ApiError> {
        let head = self.head_raw(space)?.map(|(h, _)| h.pos);
        let from = self.base(space)?.pos;
        let mut o = Ownerless { space: space.to_string(), pos: head, created_by: None, creator: None, writers: Vec::new(), others: Vec::new(), from };
        let mut writers = BTreeSet::new();
        // One entry at a time: a space's window may hold thousands.
        for p in from..=head.unwrap_or(0) {
            let Some(e) = self.entry(space, p)? else { continue };
            if e.op == "genesis" {
                o.creator = fn_account(&e.by);
                o.created_by = Some(e.by);
            } else if !crate::engine::SCHEMA_OPS.contains(&e.op.as_str()) {
                match fn_account(&e.by) {
                    Some(a) => {
                        writers.insert(a);
                    }
                    None if o.others.len() < OTHERS_MAX && !o.others.contains(&e.by) => o.others.push(e.by),
                    None => {}
                }
            }
        }
        o.writers = writers.into_iter().collect();
        Ok(o)
    }

    /// Records `owner` as the account of the ownerless `space`, once (see the module's note):
    /// `by` is who asked, for the journal.
    pub fn assign_owner(&self, space: &str, owner: u64, by: &str) -> Result<Assigned, ApiError> {
        if owner == 0 {
            return Err(ApiError::bad("bad_request", "\"owner\" is an account: a positive number"));
        }
        if !uno_space::valid_space(space) {
            return Err(ApiError::bad("bad_request", format!("bad space {space:?}")));
        }
        if crate::kv::is_kv_space(space) {
            return Err(ApiError::bad("bad_request", "a KV space is its account's by its id"));
        }
        if !valid_by(by) {
            return Err(ApiError::bad("bad_request", "\"by\": who asks, 1-128 of [A-Za-z0-9_.:@-]"));
        }
        let lock = self.space_lock(space);
        let guard = lock.lock_checked().map_err(|e| ApiError::internal("reentrant_lock", e.to_string()))?;
        let already = Cell::new(false);
        let r = self.commit(space, |head| {
            let Some(head) = head else {
                return Err(ApiError::new(404, "unknown_space", format!("space {space} does not exist")));
            };
            // Settled by the commit: the definition in force.
            let mut meta: Meta = self.meta(space)?.ok_or_else(|| ApiError::new(404, "unknown_space", format!("space {space} has no definition")))?;
            match meta.owner {
                Some(o) if o == owner => {
                    already.set(true);
                    Ok(Step::Reply(IdRecord { fp: String::new(), pos: head.pos, hash: head.hash.clone() }))
                }
                Some(o) => Err(ApiError::new(409, "owner_set", format!("the space {space} belongs to account {o}: an owner is never replaced here"))),
                None => {
                    meta.owner = Some(owner);
                    Ok(Step::Write(Draft { id: String::new(), by: by.to_string(), op: "schema".into(), args: serde_json::to_value(&meta).unwrap_or(Value::Null), diff: Vec::new(), blobs: Vec::new() }))
                }
            }
        });
        let mark = self.store.watermark();
        drop(guard);
        let (rec, _) = r?;
        self.store.sync(mark).map_err(crate::api::storage_error)?;
        Ok(Assigned { pos: rec.pos, hash: rec.hash, already: already.get() })
    }

    /// `GET` / `POST` [`OWNERS_PATH`] (see the module's note). The caller has checked that the
    /// request came in by the internal entry.
    pub fn owners_route(&self, req: &Request) -> Response {
        let r = match req.method.as_str() {
            "GET" => {
                let after = req.query_param("after").unwrap_or_default();
                let limit = req.query_param("limit").and_then(|l| l.parse::<usize>().ok()).unwrap_or(OWNERS_PAGE).clamp(1, OWNERS_PAGE);
                self.ownerless(&after, limit).map(|(spaces, next)| Response::json(200, &json!({"spaces": spaces, "next": next})))
            }
            "POST" => self.owners_post(req),
            _ => Err(ApiError::new(405, "method_not_allowed", "GET (the ownerless spaces) or POST (assign one)")),
        };
        r.unwrap_or_else(|e| e.response())
    }

    fn owners_post(&self, req: &Request) -> Result<Response, ApiError> {
        if !crate::api::json_fits(&req.body) {
            return Err(crate::api::json_too_large());
        }
        let body: Value = serde_json::from_slice(&req.body).map_err(|e| ApiError::bad("bad_request", format!("the body is not JSON: {e}")))?;
        let space = body["space"].as_str().ok_or_else(|| ApiError::bad("bad_request", "\"space\" (string) is required"))?;
        let owner = body["owner"].as_u64().ok_or_else(|| ApiError::bad("bad_request", "\"owner\" (account number) is required"))?;
        let by = body["by"].as_str().unwrap_or("owners");
        let a = self.assign_owner(space, owner, by)?;
        Ok(Response::json(200, &json!({"ok": true, "space": space, "owner": owner, "pos": a.pos, "hash": a.hash, "already": a.already})))
    }
}

// ---------------------------------------------------------------- the gateway's half

/// An app as the gateway records it: its account and its ceiling (the manifest's `ticket` line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUse {
    pub account: u64,
    pub app: String,
    pub ceiling: Option<String>,
}

/// Which account to name for an ownerless space, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proposal {
    pub space: String,
    /// `None`: no account can be told from the records — the operator names one (or none).
    pub owner: Option<u64>,
    /// `creator`, `explicit` (written by `--apply`); `writer`, `ceiling` (shown, written only when
    /// the operator names the account); or why there is none (`none`, `conflict`).
    pub source: &'static str,
    /// Whether `--apply` writes it without the operator's word: only the creator's account, or the
    /// operator's own. An owner is for good, and the weaker evidence can be made by anyone: before
    /// 10.11 any account's function could write to any space of its kind, and an app's ticket
    /// line is its developer's to write.
    pub apply: bool,
    pub why: String,
}

/// The accounts whose apps' ceilings name `space` itself — a grant on a whole kind
/// (`read:todo`) names no space in particular and is not counted.
pub fn ceiling_accounts(space: &str, apps: &[AppUse]) -> BTreeSet<u64> {
    use crate::vouch::{Grant, Target};
    let exact = |t: &Target| matches!(t, Target::Space(s) if s == space);
    let names = |c: &Ceiling| {
        c.0.iter().any(|g| match g {
            Grant::Read(t) | Grant::Create(t) => exact(t),
            Grant::Op(t, _) => t.as_ref().is_some_and(exact),
        })
    };
    apps.iter().filter(|a| a.ceiling.as_deref().and_then(|c| Ceiling::parse(c).ok()).is_some_and(|c| names(&c))).map(|a| a.account).collect()
}

/// The proposal for one ownerless space, strongest evidence first: the operator's own word
/// (`explicit`); the account whose function created it (`creator`, the journal's genesis) — the
/// two that `--apply` writes. Then, shown only: the one account whose functions wrote to it
/// (`writer`); the one account whose apps' ceilings name it (`ceiling`). Evidence that names more
/// than one account, or a space that a user or an admin wrote to on the public API besides,
/// proposes nothing (`conflict`): the operator decides.
pub fn propose(o: &Ownerless, apps: &[AppUse], explicit: Option<u64>) -> Proposal {
    let space = o.space.clone();
    let ceilings = ceiling_accounts(&o.space, apps);
    let list = |s: &BTreeSet<u64>| s.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
    let writers: BTreeSet<u64> = o.writers.iter().copied().collect();
    let evidence = format!("creator {}, writers [{}], others [{}], ceilings [{}]", o.created_by.as_deref().unwrap_or("not held"), list(&writers), o.others.join(", "), list(&ceilings));
    let p = |owner, source, apply, why| Proposal { space: space.clone(), owner, source, apply, why };
    if let Some(a) = explicit {
        return p(Some(a), "explicit", true, format!("named by the operator ({evidence})"));
    }
    // Everyone the records connect to the space.
    let mut all: BTreeSet<u64> = writers.clone();
    all.extend(o.creator);
    all.extend(ceilings.iter().copied());
    if all.len() > 1 {
        return p(None, "conflict", false, format!("more than one account: {evidence}"));
    }
    if !o.others.is_empty() {
        return p(None, "conflict", false, format!("written by others than functions: {evidence}"));
    }
    match (o.creator, writers.iter().next(), ceilings.iter().next()) {
        (Some(a), _, _) => p(Some(a), "creator", true, format!("created by {}", o.created_by.as_deref().unwrap_or("?"))),
        (None, Some(&a), _) => p(Some(a), "writer", false, format!("written only by account {a}'s functions; not applied without --assign ({evidence})")),
        (None, None, Some(&a)) => p(Some(a), "ceiling", false, format!("only account {a}'s apps name it in their ticket line; not applied without --assign ({evidence})")),
        (None, None, None) => p(None, "none", false, format!("no account in the records ({evidence})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(space: &str, created_by: Option<&str>, writers: &[u64]) -> Ownerless {
        Ownerless { space: space.into(), pos: Some(3), created_by: created_by.map(String::from), creator: created_by.and_then(fn_account), writers: writers.to_vec(), others: Vec::new(), from: 0 }
    }

    fn app(account: u64, ceiling: &str) -> AppUse {
        AppUse { account, app: format!("app{account}"), ceiling: Some(ceiling.into()) }
    }

    #[test]
    fn a_function_principal_names_its_account() {
        assert_eq!(fn_account("fn:7:todo"), Some(7));
        assert_eq!(fn_account("fn:7:a:b"), Some(7));
        assert_eq!((fn_account("fn:0:todo"), fn_account("alice"), fn_account("fn:x:todo"), fn_account("fn:7")), (None, None, None, None));
        assert!(valid_by("spark-serve-owners") && valid_by("release-1111"));
        assert!(!valid_by("spark-serve owners") && !valid_by(""));
    }

    #[test]
    fn only_the_creator_is_applied_by_itself_and_two_accounts_name_none() {
        let apps = [app(7, "read:todo:main, op:todo/insert"), app(8, "read:shop:main"), AppUse { account: 9, app: "plain".into(), ceiling: None }, app(10, "not a ceiling at all")];
        // The creator, when nothing else points elsewhere: applied.
        let p = propose(&o("todo:main", Some("fn:7:todo"), &[7]), &apps, None);
        assert_eq!((p.owner, p.source, p.apply), (Some(7), "creator", true));
        // Written only by one account's functions (the genesis no longer held, or an admin's):
        // shown, not applied.
        let p = propose(&o("todo:old", None, &[7]), &apps, None);
        assert_eq!((p.owner, p.source, p.apply), (Some(7), "writer", false));
        assert!(p.why.contains("--assign"), "{}", p.why);
        // Only the gateway's records: one account's ticket line names the space itself. Shown only.
        let p = propose(&o("shop:main", Some("alice"), &[]), &apps, None);
        assert_eq!((p.owner, p.source, p.apply), (Some(8), "ceiling", false));
        // Two accounts in the records: nothing proposed, both named.
        let p = propose(&o("todo:main", Some("fn:7:todo"), &[7, 8]), &apps, None);
        assert_eq!((p.owner, p.source, p.apply), (None, "conflict", false));
        assert!(p.why.contains('8'), "{}", p.why);
        let p = propose(&o("shop:main", Some("fn:7:shop"), &[]), &apps, None);
        assert_eq!((p.owner, p.source), (None, "conflict"), "created by 7, named by 8's apps");
        // A user or an admin wrote to it on the public API: no function's alone, even its creator's.
        let mut w = o("todo:main", Some("fn:7:todo"), &[7]);
        w.others = vec!["alice".into()];
        let p = propose(&w, &apps, None);
        assert_eq!((p.owner, p.source, p.apply), (None, "conflict", false));
        assert!(p.why.contains("alice"), "{}", p.why);
        // Nothing at all: none.
        assert_eq!(propose(&o("bank:old", Some("ops"), &[]), &apps, None).source, "none");
        // The operator's word goes first and is applied, the evidence kept in the reason.
        let p = propose(&o("todo:main", Some("fn:7:todo"), &[7, 8]), &apps, Some(8));
        assert_eq!((p.owner, p.source, p.apply), (Some(8), "explicit", true));
        assert!(p.why.contains("fn:7:todo"), "{}", p.why);
    }

    #[test]
    fn only_a_grant_naming_the_space_itself_counts() {
        assert!(ceiling_accounts("todo:main", &[app(7, "op:insert")]).is_empty(), "an op grant without a target");
        assert!(ceiling_accounts("todo:main", &[app(7, "space:create:todo")]).is_empty(), "a kind");
        assert!(ceiling_accounts("legacy:a", &[app(7, "read:legacy, op:legacy/insert")]).is_empty(), "a kind");
        assert!(ceiling_accounts("todo:main", &[app(7, "read:todo:other")]).is_empty());
        assert_eq!(ceiling_accounts("todo:main", &[app(7, "read:todo:main")]).into_iter().collect::<Vec<_>>(), vec![7]);
    }
}
