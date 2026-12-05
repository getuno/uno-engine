// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Tickets: Biscuit v3 tokens signed with an ed25519 root key (M1_SPEC §4).
//!
//! Authority block: `user("alice")`, `app("tracker")`, `space("tracker:acme")` (or `space("*")`),
//! `right("read"|"op"|"admin")`, `check if time($t), $t <= <expiry>`. Attenuation is plain
//! Biscuit blocks appended by the holder (`check if operation("read")`, a shorter expiry).
//!
//! The guardian reads the identity from the authority block only (a block appended later cannot
//! add `user` or `right` facts the authorizer trusts), then runs the token's checks against the
//! request: `time(now)`, `operation(<op>)`, `req_space(<space in the URL>)`, policy
//! `allow if user($u)`. (`req_space`, not `space`: an authorizer `space` fact would merge with the
//! authority's own `space` facts and make `check if space(…)` in an attenuation block vacuous.)
//!
//! Codes (docs-draft/services/pass.md): bad signature, a failed check other than the expiry, or
//! a missing right → `ticket_invalid`; the expiry → `ticket_expired`; another space →
//! `wrong_space`. All 403; a missing ticket is `ticket_invalid` too.

use biscuit_auth::builder::{Fact, Term};
use biscuit_auth::{Algorithm, AuthorizerBuilder, AuthorizerLimits, Biscuit, BlockBuilder, KeyPair, PrivateKey, PublicKey};
use std::time::Duration;

pub use uno_guardian_core::policy::{Effective, Ticket, TicketError};
pub use uno_guardian_core::time::{parse_rfc3339, rfc3339};

/// Parses a 32-byte ed25519 public key in hex (optionally prefixed `ed25519/`). A private key
/// file's text (`ed25519-private/…`, what `uno-ticket keygen` writes) is refused: the guardian
/// gets the root's public key only, and a private key pasted where the public one goes must
/// fail, not be read as a public key of the same length.
pub fn parse_public_key(hex: &str) -> Result<PublicKey, String> {
    let h = hex.trim();
    if h.starts_with("ed25519-private/") {
        return Err("this is a private key: the guardian takes the public key only (uno-ticket pubkey --key <file>)".into());
    }
    let h = h.strip_prefix("ed25519/").unwrap_or(h);
    PublicKey::from_bytes_hex(h, Algorithm::Ed25519).map_err(|e| format!("bad public key: {e}"))
}

/// Parses a private key in hex (optionally prefixed `ed25519-private/`).
pub fn parse_private_key(hex: &str) -> Result<KeyPair, String> {
    let h = hex.trim();
    let h = h.strip_prefix("ed25519-private/").unwrap_or(h);
    let pk = PrivateKey::from_bytes_hex(h, Algorithm::Ed25519).map_err(|e| format!("bad private key: {e}"))?;
    Ok(KeyPair::from(&pk))
}

fn limits() -> AuthorizerLimits {
    // Defaults allow 1 ms, too tight for a cold wasm cell; the facts are a handful.
    AuthorizerLimits { max_facts: 1000, max_iterations: 100, max_time: Duration::from_millis(200) }
}

fn str_term(s: &str) -> Term {
    Term::Str(s.to_string())
}

fn query_strings(token: &Biscuit, rule: &str) -> Result<Vec<String>, String> {
    let mut a = AuthorizerBuilder::new().set_limits(limits()).build(token).map_err(|e| e.to_string())?;
    let out: Vec<(String,)> = a.query(rule).map_err(|e| e.to_string())?;
    let mut v: Vec<String> = out.into_iter().map(|(s,)| s).collect();
    v.sort();
    v.dedup();
    Ok(v)
}

/// Parses and verifies the signature of a ticket and reads its authority facts. Runs no checks.
pub fn inspect(b64: &str, root: &PublicKey) -> Result<(Biscuit, Ticket), TicketError> {
    let token = Biscuit::from_base64(b64.trim(), *root).map_err(|e| TicketError::Invalid(e.to_string()))?;
    let q = |r: &str| query_strings(&token, r).map_err(TicketError::Invalid);
    let users = q("data($u) <- user($u)")?;
    let [user] = users.as_slice() else {
        return Err(TicketError::Invalid("the ticket must name exactly one user".into()));
    };
    let ticket = Ticket {
        user: user.clone(),
        app: q("data($a) <- app($a)")?.into_iter().next().unwrap_or_default(),
        spaces: q("data($s) <- space($s)")?,
        rights: q("data($r) <- right($r)")?,
        blocks: token.block_count(),
        expires: expiry_in(&token.print_block_source(0).unwrap_or_default()),
        effective: effective(&token),
        stable_until: stable_until(&token),
    };
    Ok((token, ticket))
}

/// Until when a successful check of this token keeps succeeding for the same `(operation,
/// space)`: time enters Biscuit only through the authorizer's `time(now)` fact, so if every
/// statement mentioning `time(` is exactly `check if time($t), $t <= <date>`, the outcome is
/// fixed up to the earliest such date. Anything else that reads the time (a not-before, a rule
/// over `time`) — `None`, never cached.
pub fn stable_until(token: &Biscuit) -> Option<u64> {
    let mut until = u64::MAX;
    for i in 0..token.block_count() {
        let src = token.print_block_source(i).ok()?;
        for stmt in src.split(';') {
            let st = stmt.trim();
            if !st.contains("time(") && !st.contains("$t") {
                continue;
            }
            let date = st.strip_prefix("check if time($t), $t <= ")?;
            until = until.min(parse_rfc3339(date)?);
        }
    }
    Some(until)
}

/// The earliest date compared with `$t <=` in a block's source (how `issue`/`attenuate` and the
/// usual Biscuit tools write an expiry).
fn expiry_in(src: &str) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut rest = src;
    while let Some(at) = rest.find("$t <= ") {
        rest = &rest[at + 6..];
        if let Some(t) = rest.get(..20).and_then(parse_rfc3339) {
            best = Some(best.map_or(t, |b| b.min(t)));
        }
    }
    best
}

fn effective(token: &Biscuit) -> Effective {
    let mut e = Effective::default();
    for i in 0..token.block_count() {
        let src = token.print_block_source(i).unwrap_or_default();
        if let Some(t) = expiry_in(&src) {
            e.expires = Some(e.expires.map_or(t, |b| b.min(t)));
        }
        for line in src.lines() {
            let l = line.trim();
            if !l.starts_with("check if") {
                continue;
            }
            if l.contains("operation(\"read\")") {
                e.read_only = true;
            }
            let mut rest = l;
            while let Some(at) = rest.find("req_space(\"") {
                rest = &rest[at + 11..];
                if let Some(end) = rest.find('"') {
                    e.spaces.push(rest[..end].to_string());
                }
            }
        }
    }
    e.spaces.sort();
    e.spaces.dedup();
    e
}

/// `operation` for a call that addresses no space and does nothing but describe the ticket
/// (`whoami`): every operation fact is supplied, so only the ticket's other checks (the time
/// above all) decide.
pub const ANY_OPERATION: &str = "*";

/// Verifies `b64` for `operation` (`read`, `op`, `admin`; [`ANY_OPERATION`] only without a
/// space) on `space` at `now_secs`. The ticket needs `right(<operation>)` for a space request.
///
/// Without a space (`whoami`, `/v1/run`) the ticket's own checks still run, the expiry first:
/// Biscuit evaluates them, nothing is read from the printed source. A space narrowing
/// (`check if req_space(…)`) is met for the spaces it names, since such a call touches no space
/// (whatever `/v1/run`'s code then does is checked again, request by request); a narrowing this
/// cannot see refuses the call — fails closed.
pub fn authorize(
    b64: &str,
    root: &PublicKey,
    now_secs: u64,
    operation: &str,
    space: Option<&str>,
) -> Result<Ticket, TicketError> {
    let (token, ticket) = inspect(b64, root)?;
    let any = operation == ANY_OPERATION;
    if any && space.is_some() {
        return Err(TicketError::Invalid("a space request names its operation".into()));
    }
    let ops: &[&str] = if any { &["read", "op", "admin"] } else { core::slice::from_ref(&operation) };
    let mut b = AuthorizerBuilder::new()
        .set_limits(limits())
        .fact(Fact::new("time".into(), vec![Term::Date(now_secs)]))
        .map_err(|e| TicketError::Invalid(e.to_string()))?;
    for op in ops {
        b = b.fact(Fact::new("operation".into(), vec![str_term(op)])).map_err(|e| TicketError::Invalid(e.to_string()))?;
    }
    let req_spaces: Vec<&str> = match space {
        Some(s) => vec![s],
        None => ticket.effective.spaces.iter().map(String::as_str).collect(),
    };
    for s in req_spaces {
        b = b.fact(Fact::new("req_space".into(), vec![str_term(s)])).map_err(|e| TicketError::Invalid(e.to_string()))?;
    }
    let mut a = b
        .policy("allow if user($u)")
        .and_then(|b| b.build(&token))
        .map_err(|e| TicketError::Invalid(e.to_string()))?;
    if let Err(e) = a.authorize() {
        return Err(classify(e));
    }
    if let Some(s) = space {
        if !ticket.covers_space(s) {
            return Err(TicketError::WrongSpace);
        }
        if !ticket.has_right(operation) {
            return Err(TicketError::Denied(format!("the ticket has no right(\"{operation}\") for this call")));
        }
    }
    Ok(ticket)
}

fn classify(e: biscuit_auth::error::Token) -> TicketError {
    use biscuit_auth::error::{FailedCheck, Logic, Token};
    let checks = match &e {
        Token::FailedLogic(Logic::Unauthorized { checks, .. }) | Token::FailedLogic(Logic::NoMatchingPolicy { checks }) => {
            checks.clone()
        }
        _ => return TicketError::Invalid(e.to_string()),
    };
    let rules: Vec<String> = checks
        .iter()
        .map(|c| match c {
            FailedCheck::Block(b) => b.rule.clone(),
            FailedCheck::Authorizer(a) => a.rule.clone(),
        })
        .collect();
    if rules.iter().any(|r| r.contains("time(")) {
        return TicketError::Expired;
    }
    if rules.is_empty() {
        return TicketError::Invalid(e.to_string());
    }
    TicketError::Denied(format!("the ticket refuses this request: {}", rules.join("; ")))
}

/// Issues a ticket. `expires` is RFC 3339 (`2026-10-31T00:00:00Z`).
pub fn issue(root: &KeyPair, user: &str, app: &str, spaces: &[&str], rights: &[&str], expires: &str) -> Result<String, String> {
    let e = |e: biscuit_auth::error::Token| e.to_string();
    let mut b = Biscuit::builder()
        .fact(Fact::new("user".into(), vec![str_term(user)]))
        .and_then(|b| b.fact(Fact::new("app".into(), vec![str_term(app)])))
        .map_err(e)?;
    for s in spaces {
        b = b.fact(Fact::new("space".into(), vec![str_term(s)])).map_err(e)?;
    }
    for r in rights {
        b = b.fact(Fact::new("right".into(), vec![str_term(r)])).map_err(e)?;
    }
    let exp = parse_rfc3339(expires).ok_or_else(|| format!("bad expiry {expires:?}, want 2026-10-31T00:00:00Z"))?;
    b = b.check(format!("check if time($t), $t <= {}", rfc3339(exp)).as_str()).map_err(e)?;
    b.build(root).map_err(e)?.to_base64().map_err(e)
}

/// Issues a service ticket for one call of a function (`service.rs`): `user`, `app`, the one
/// space and right, `account` and `invocation` facts for the record, the expiry.
#[allow(clippy::too_many_arguments)]
pub fn issue_service(root: &KeyPair, user: &str, app: &str, space: &str, right: &str, account: u64, invocation: &str, expires: &str) -> Result<String, String> {
    let e = |e: biscuit_auth::error::Token| e.to_string();
    let exp = parse_rfc3339(expires).ok_or_else(|| format!("bad expiry {expires:?}"))?;
    Biscuit::builder()
        .fact(Fact::new("user".into(), vec![str_term(user)]))
        .and_then(|b| b.fact(Fact::new("app".into(), vec![str_term(app)])))
        .and_then(|b| b.fact(Fact::new("space".into(), vec![str_term(space)])))
        .and_then(|b| b.fact(Fact::new("right".into(), vec![str_term(right)])))
        .and_then(|b| b.fact(Fact::new("account".into(), vec![Term::Integer(account as i64)])))
        .and_then(|b| b.fact(Fact::new("invocation".into(), vec![str_term(invocation)])))
        .and_then(|b| b.check(format!("check if time($t), $t <= {}", rfc3339(exp)).as_str()))
        .map_err(e)?
        .build(root)
        .map_err(e)?
        .to_base64()
        .map_err(e)
}

/// Appends a block: optionally `check if operation("read")`, and an expiry at `until_secs`.
pub fn attenuate(b64: &str, root: &PublicKey, read_only: bool, until_secs: Option<u64>) -> Result<String, TicketError> {
    let token = Biscuit::from_base64(b64.trim(), *root).map_err(|e| TicketError::Invalid(e.to_string()))?;
    attenuate_token(&token, read_only, until_secs)
}

/// Same as [`attenuate`] for a token already parsed (and verified).
pub fn attenuate_token(token: &Biscuit, read_only: bool, until_secs: Option<u64>) -> Result<String, TicketError> {
    let e = |e: biscuit_auth::error::Token| TicketError::Invalid(e.to_string());
    let mut blk = BlockBuilder::new();
    if read_only {
        blk = blk.check("check if operation(\"read\")").map_err(e)?;
    }
    if let Some(t) = until_secs {
        blk = blk.check(format!("check if time($t), $t <= {}", rfc3339(t)).as_str()).map_err(e)?;
    }
    token.append(blk).map_err(e)?.to_base64().map_err(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_792_000_000; // 2026-10-15

    fn keys() -> KeyPair {
        KeyPair::new()
    }

    #[test]
    fn issue_verify_and_codes() {
        let k = keys();
        let other = keys();
        let t = issue(&k, "alice", "tracker", &["tracker:acme"], &["read", "op"], "2026-10-31T00:00:00Z").unwrap();
        let ok = authorize(&t, &k.public(), NOW, "read", Some("tracker:acme")).unwrap();
        assert_eq!((ok.user.as_str(), ok.app.as_str()), ("alice", "tracker"));
        assert_eq!(ok.rights, vec!["op", "read"]);
        assert_eq!(authorize(&t, &other.public(), NOW, "read", Some("tracker:acme")).unwrap_err().code(), "ticket_invalid");
        assert_eq!(authorize("garbage", &k.public(), NOW, "read", None).unwrap_err().code(), "ticket_invalid");
        assert_eq!(authorize(&t, &k.public(), NOW + 30 * 86400, "read", Some("tracker:acme")).unwrap_err(), TicketError::Expired);
        assert_eq!(authorize(&t, &k.public(), NOW, "read", Some("bank:main")).unwrap_err(), TicketError::WrongSpace);
        assert_eq!(authorize(&t, &k.public(), NOW, "admin", Some("tracker:acme")).unwrap_err().code(), "ticket_invalid");
        assert!(authorize(&t, &k.public(), NOW, "read", None).is_ok());

        let star = issue(&k, "root", "tracker", &["*"], &["admin"], "2026-10-31T00:00:00Z").unwrap();
        assert!(authorize(&star, &k.public(), NOW, "admin", Some("bank:main")).is_ok());
    }

    #[test]
    fn attenuation_narrows_and_cannot_widen() {
        let k = keys();
        let t = issue(&k, "alice", "bank", &["bank:main"], &["read", "op"], "2026-10-31T00:00:00Z").unwrap();
        let ro = attenuate(&t, &k.public(), true, Some(NOW + 60)).unwrap();
        let ok = authorize(&ro, &k.public(), NOW, "read", Some("bank:main")).unwrap();
        assert_eq!(ok.expires, parse_rfc3339("2026-10-31T00:00:00Z"), "as issued");
        assert_eq!(ok.effective, Effective { read_only: true, expires: Some(NOW + 60), spaces: vec![] });
        assert_eq!(inspect(&t, &k.public()).unwrap().1.expires, parse_rfc3339("2026-10-31T00:00:00Z"));
        assert_eq!(authorize(&ro, &k.public(), NOW, "op", Some("bank:main")).unwrap_err().code(), "ticket_invalid");
        assert_eq!(authorize(&ro, &k.public(), NOW + 61, "read", Some("bank:main")).unwrap_err(), TicketError::Expired);

        // A holder-appended block asserting more rights or another user is not trusted.
        let token = Biscuit::from_base64(&t, k.public()).unwrap();
        let widened = token
            .append(BlockBuilder::new().code("right(\"admin\"); user(\"mallory\"); space(\"*\");").unwrap())
            .unwrap()
            .to_base64()
            .unwrap();
        let w = authorize(&widened, &k.public(), NOW, "read", Some("bank:main")).unwrap();
        assert_eq!(w.user, "alice");
        assert!(!w.has_right("admin"));
        assert_eq!(authorize(&widened, &k.public(), NOW, "admin", Some("bank:main")).unwrap_err().code(), "ticket_invalid");
        assert_eq!(authorize(&widened, &k.public(), NOW, "read", Some("tracker:acme")).unwrap_err(), TicketError::WrongSpace);
        // A ticket for every space narrowed to one with req_space.
        let star = issue(&k, "alice", "bank", &["*"], &["read"], "2026-10-31T00:00:00Z").unwrap();
        let star_token = Biscuit::from_base64(&star, k.public()).unwrap();
        let one = star_token
            .append(BlockBuilder::new().code("check if req_space(\"bank:main\");").unwrap())
            .unwrap()
            .to_base64()
            .unwrap();
        let narrowed = authorize(&one, &k.public(), NOW, "read", Some("bank:main")).unwrap();
        assert_eq!(narrowed.effective, Effective { read_only: false, expires: parse_rfc3339("2026-10-31T00:00:00Z"), spaces: vec!["bank:main".into()] });
        assert_eq!(authorize(&one, &k.public(), NOW, "read", Some("bank:other")).unwrap_err().code(), "ticket_invalid");
        assert!(authorize(&star, &k.public(), NOW, "read", Some("bank:other")).is_ok());
    }

    #[test]
    fn stable_until_only_for_plain_expiries() {
        let k = keys();
        let t = issue(&k, "alice", "bank", &["bank:main"], &["read"], "2026-10-31T00:00:00Z").unwrap();
        let tok = |b64: &str| Biscuit::from_base64(b64, k.public()).unwrap();
        assert_eq!(stable_until(&tok(&t)), parse_rfc3339("2026-10-31T00:00:00Z"));
        let ro = attenuate(&t, &k.public(), true, Some(NOW + 60)).unwrap();
        assert_eq!(inspect(&ro, &k.public()).unwrap().1.stable_until, Some(NOW + 60));
        // A not-before, or time in a rule: the outcome moves with the clock.
        for code in ["check if time($t), $t >= 2026-10-01T00:00:00Z;", "late($t) <- time($t), $t > 2026-10-01T00:00:00Z; check if operation(\"read\");"] {
            let other = tok(&t).append(BlockBuilder::new().code(code).unwrap()).unwrap().to_base64().unwrap();
            assert_eq!(inspect(&other, &k.public()).unwrap().1.stable_until, None, "{code}");
        }
        // No time at all: stable for good.
        let no_time = Biscuit::builder().code("user(\"u\"); right(\"read\"); space(\"*\");").unwrap().build(&k).unwrap().to_base64().unwrap();
        assert_eq!(inspect(&no_time, &k.public()).unwrap().1.stable_until, Some(u64::MAX));
    }

    #[test]
    fn a_private_key_is_not_taken_for_the_public_one() {
        let k = keys();
        let file_text = format!("ed25519-private/{}\n", k.private().to_bytes_hex());
        assert!(parse_public_key(&file_text).unwrap_err().contains("private key"));
        assert_eq!(parse_private_key(&file_text).unwrap().public().to_bytes_hex(), k.public().to_bytes_hex());
    }

    #[test]
    fn keys_hex_round_trip() {
        let k = keys();
        let k2 = parse_private_key(&k.private().to_bytes_hex()).unwrap();
        assert_eq!(k2.public().to_bytes_hex(), k.public().to_bytes_hex());
        assert!(parse_public_key(&format!("ed25519/{}", k.public().to_bytes_hex())).is_ok());
    }
}
