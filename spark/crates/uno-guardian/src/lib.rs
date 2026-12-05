// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation guardian for std hosts (strategy/foundation/M1_SPEC.md §3–6, §15): a thin
//! facade over `uno-guardian-core` (routing, commit protocol, invariants, `no_std`) with
//! `uno-policy`'s native Biscuit + Cedar as its [`Policy`]. Hosts N (`uno-foundation-serve`)
//! and S (`guest/uno-guardian-cell`) build against this crate; the API and paths of the demo
//! (`uno_guardian::{Guardian, Config, MemStore, ticket, ops, api, …}`) are kept.
//!
//! The guardian owns the spaces: it verifies tickets (Biscuit), applies policies (Cedar), runs
//! ops through an [`OpRunner`], checks their diffs and invariants and writes the journal. It
//! knows nothing about where it lives: a host gives it a [`Store`] (key-value with CAS, or
//! [`MemStore`] over a [`JournalSink`]), an [`OpRunner`], an [`Upstream`] (`/v1/run`) and a
//! [`Clock`], and feeds it transport-agnostic [`Request`]s through `Guardian::handle`.

pub use uno_guardian_core::{api, batch, engine, kv, ops, policy, sink, store, sync, time};
pub use uno_guardian_core::{
    ApiError, Batch, BatchResult, Clock, JournalSink, Lsn, MemSink, MemStore, MsgPolicy, NoSink, OpRunner, Policy, PolicyId, Request, Response, RowRule, RowRules, RunError,
    Store, StoreError, StoreResult, TicketCache, Upstream, UpstreamReply, Write, space_of,
};
pub use uno_policy::{NativePolicy, biscuit_auth, cedar, ticket};

pub mod internal;
pub mod service;

use std::ops::{Deref, DerefMut};

use biscuit_auth::PublicKey;

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
}

/// Static configuration of a guardian.
pub struct Config {
    /// Root public key tickets are signed with.
    pub root: PublicKey,
    /// The guardian's own base URL (without `/v1`) as code run by `/v1/run` should call it;
    /// `api` in the code's input is this plus `/v1`. `None`: taken from the request's `Host` /
    /// `X-Forwarded-Proto`.
    pub public_url: Option<String>,
}

/// The native policy engine behind a ticket cache and (feature `predicates`) row rules.
#[cfg(feature = "predicates")]
pub type HostPolicy = TicketCache<RowRules<NativePolicy>>;
/// The native policy engine behind a ticket cache.
#[cfg(not(feature = "predicates"))]
pub type HostPolicy = TicketCache<NativePolicy>;

#[cfg(feature = "predicates")]
fn host_policy(root: PublicKey) -> HostPolicy {
    TicketCache::new(RowRules::new(NativePolicy::new(root)))
}
#[cfg(not(feature = "predicates"))]
fn host_policy(root: PublicKey) -> HostPolicy {
    TicketCache::new(NativePolicy::new(root))
}

/// The core guardian with the native policy engine.
pub type CoreGuardian<S, R, U, C> = uno_guardian_core::Guardian<S, R, U, C, HostPolicy>;

/// [`CoreGuardian`] built from a [`Config`]; everything else (`handle`, `handle_queue`, the
/// fields) through `Deref`. `P` is [`HostPolicy`] (tickets cached) unless built with
/// [`Guardian::uncached`].
pub struct Guardian<S, R, U, C, P = HostPolicy>(pub uno_guardian_core::Guardian<S, R, U, C, P>);

impl<S: Store, R: OpRunner, U: Upstream, C: Clock> Guardian<S, R, U, C, HostPolicy> {
    pub fn new(store: S, runner: R, upstream: U, clock: C, config: Config) -> Self {
        let core = uno_guardian_core::Config { public_url: config.public_url, ..Default::default() };
        Guardian(uno_guardian_core::Guardian::new(store, runner, upstream, clock, host_policy(config.root), core))
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock> Guardian<S, R, U, C, NativePolicy> {
    /// Without the ticket cache: for a host that builds a guardian per request (the Spark
    /// cell — nothing survives the call, so a cache would only cost code size).
    pub fn uncached(store: S, runner: R, upstream: U, clock: C, config: Config) -> Self {
        let core = uno_guardian_core::Config { public_url: config.public_url, ..Default::default() };
        Guardian(uno_guardian_core::Guardian::new(store, runner, upstream, clock, NativePolicy::new(config.root), core))
    }
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    /// With any policy engine: the wasm host (`uno-policy-host`, one instance per space) on N,
    /// the same module the guardian PD runs.
    pub fn with_policy(store: S, runner: R, upstream: U, clock: C, config: Config, policy: P) -> Self {
        let core = uno_guardian_core::Config { public_url: config.public_url, ..Default::default() };
        Guardian(uno_guardian_core::Guardian::new(store, runner, upstream, clock, policy, core))
    }
}

impl<S, R, U, C, P> Deref for Guardian<S, R, U, C, P> {
    type Target = uno_guardian_core::Guardian<S, R, U, C, P>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S, R, U, C, P> DerefMut for Guardian<S, R, U, C, P> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_m1;
#[cfg(test)]
mod tests_pass;
