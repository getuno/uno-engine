// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs of small pure parts of the guardian's rights boundary (bounded model checking:
//! every input up to the stated sizes, not samples). Run one at a time:
//!
//! ```text
//! cargo kani -p uno-guardian-core --harness proofs::ticket_errors_never_pass
//! cargo kani -p uno-guardian-core --harness proofs::names_cannot_split_a_key
//! ```
//!
//! Tried and dropped (CBMC out of 4 GB or over 5 minutes on this machine, 25.10): the batch
//! encode/decode round trip and `decode` totality, row-key injectivity through `format!`, and
//! the row-rule evaluator (recursive `Val` clones). Those are checked by proptest instead
//! (`crates/uno-guardian/tests/props.rs`: `batch_encoding_round_trips`, `wire_and_native_decide_alike`).

use alloc::string::String;

use crate::policy::TicketError;

/// Deny by default for tickets: every refusal is a 4xx/5xx, never an answer that passes;
/// only an engine that could not be asked is `503` (retry), every other refusal `403`.
#[kani::proof]
fn ticket_errors_never_pass() {
    let e = match kani::any::<u8>() % 6 {
        0 => TicketError::Missing,
        1 => TicketError::Invalid(String::new()),
        2 => TicketError::Expired,
        3 => TicketError::WrongSpace,
        4 => TicketError::Denied(String::new()),
        _ => TicketError::Unavailable(String::new()),
    };
    let s = e.status();
    assert!(s == 403 || s == 503);
    assert!((s == 503) == matches!(e, TicketError::Unavailable(_)));
}

/// Store keys are `s/{space}/r/{table}/{id}` (M1_SPEC §3): a valid space, table or row id is
/// never empty and never holds a `/`, so a key splits back into one (space, table, id) only —
/// a row of one table or space can never be addressed as another's (the `writes` check and the
/// policy both name rows by these keys). Every string of up to 4 bytes.
#[kani::proof]
#[kani::unwind(6)]
fn names_cannot_split_a_key() {
    let b: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    let Ok(s) = core::str::from_utf8(&b[..len]) else { return };
    if uno_space::valid_name(s) {
        assert!(!s.is_empty() && !s.contains('/'));
    }
    if uno_space::valid_space(s) {
        assert!(!s.contains('/') && s.contains(':'));
    }
}
