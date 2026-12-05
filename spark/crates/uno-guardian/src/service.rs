// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Host calls `space.*` of a Spark cell (WIT `uno:spark/space`, M1_SPEC §16 item 4): who calls and
//! with what rights.
//!
//! The gateway knows the caller for sure — the invocation it issued: `{account, app,
//! invocation_id}` — and the function's **ceiling**, the `ticket` line of its manifest
//! (docs-draft/manifest.md «Ticket strings»; `[fn.<name>] ticket = "read:shop:main, op:shop/mark_paid"`).
//! It sends both with the call ([`Caller`]), plus the user's ticket if the request that started
//! the invocation carried one. The guardian then:
//!
//! 1. checks the call against the ceiling ([`Ceiling::allows`]): outside it → `403 ticket_invalid`,
//!    the message names the grant that would be needed;
//! 2. picks the ticket: the user's (so the call has the user's rights ∩ the ceiling, and the
//!    policy sees the user), or a **service ticket** minted for this one call (pass.md «Service
//!    tickets»): `user("fn:<account>:<app>")`, `app`, the one space, the one right, 5 minutes, and
//!    `account`/`invocation` facts for the record;
//! 3. answers the call as the public API would (`/v1/spaces/{space}/query|op|head`), policy, ops,
//!    invariants and all — but only on a space of the caller's account
//!    (`Guardian::handle_vouched`): a ceiling names kinds (`read:todo`), not accounts, so account
//!    B's `read:todo` does not reach account A's `todo:main`; a space the call defines
//!    (`space:create:<kind>`) is recorded as the caller's account's.
//!
//! The service principal is `fn:<account>:<app>`, not `fn:<app>` as pass.md drafts it: two
//! accounts can both name a function `stripe_hook`, and a policy must be able to tell them apart.


use crate::api::{ApiError, Request, Response};
use crate::internal::InternalConfig;
use crate::ticket::{self, TicketError};
use crate::{Clock, Guardian, OpRunner, Policy, Store, Upstream};

/// Lifetime of a minted service ticket (pass.md: 5 minutes, minted per call).
pub const SERVICE_TICKET_TTL_S: u64 = 300;

pub use uno_guardian_core::vouch::{APP_HEADER, CEILING_HEADER, INVOCATION_HEADER, TICKET_HEADER};

pub use uno_guardian_core::vouch::{Caller, Ceiling, Grant, SpaceCall, Target};

/// A user's ticket is used only if it is a Biscuit at all; anything else in `Authorization` (an
/// app's own JWT, a webhook's secret) is not a ticket of ours, and the call is a service call.
fn is_biscuit(b64: &str) -> bool {
    crate::biscuit_auth::UnverifiedBiscuit::from_base64(b64.trim()).is_ok()
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// `/internal/space/{space}/{query|op|head}`.
    pub(crate) fn space_call(&self, req: &Request, cfg: &InternalConfig, rest: &str) -> Result<Response, ApiError> {
        let call = SpaceCall::parse(rest, &req.body)?;
        let SpaceCall { space, action, method, operation, op_name } = &call;
        let mut caller = Caller::from_headers(req)?;
        if req.header(uno_guardian_core::vouch::CEILING_HEADER).is_none() {
            // A call vouched without a ceiling (the node-local route of a cell system): the one the
            // gateway registered for the app, or nothing.
            if let Some(c) = cfg.ceilings.lock().unwrap_or_else(|e| e.into_inner()).get(&(caller.account, caller.app.clone())) {
                caller.ceiling = c.clone();
            }
        }
        // An account's KV is that account's: no ceiling reaches another one's (`read:kv`,
        // `op:kv/put` name a kind, which would cover every `kv:<n>`).
        if crate::kv::is_kv_space(space) && *space != crate::kv::kv_space(caller.account) {
            return Err(TicketError::Denied("the KV of another account".into()).into());
        }
        if !caller.ceiling.allows(operation, space, op_name.as_deref()) {
            let need = Ceiling::needed(operation, space, op_name.as_deref());
            return Err(TicketError::Denied(format!("outside the function's ceiling: the manifest's ticket line needs {need}")).into());
        }
        // The name the function uses → the space's id (names per account): checked
        // against the ceiling as named, minted and answered for the id.
        let names = uno_guardian_core::names::names_of(req, operation);
        let space = &self.resolve_vouched(caller.account, space, names)?;
        let bearer = match caller.ticket.as_deref().filter(|t| is_biscuit(t)) {
            Some(t) => t.to_string(),
            None => {
                let key = cfg.service_key.as_ref().ok_or_else(|| ApiError::new(403, "ticket_invalid", "no user's ticket, and this guardian mints no service tickets"))?;
                let exp = ticket::rfc3339(self.clock.now_ms() / 1000 + SERVICE_TICKET_TTL_S);
                ticket::issue_service(key, &caller.service_user(), &caller.app, space, operation, caller.account, &caller.invocation, &exp).map_err(|e| ApiError::internal("ticket_mint", e))?
            }
        };
        let r = Request {
            method: (*method).into(),
            path: format!("/v1/spaces/{space}/{action}"),
            query: String::new(),
            headers: uno_guardian_core::names::vouched_headers(req, operation, format!("Bearer {bearer}")),
            body: req.body.clone(),
        };
        // Only the caller's account's spaces, whatever the ceiling and whichever ticket
        // (`Guardian::handle_vouched`): a ceiling names kinds and spaces, not accounts.
        let mut a = self.handle_vouched(&r, caller.account);
        // CORS is for browsers; a cell gets the answer itself.
        a.headers.retain(|(k, _)| !k.starts_with("access-control-"));
        Ok(a)
    }
}
