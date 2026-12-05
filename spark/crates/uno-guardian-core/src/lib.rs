// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation guardian core (M1_SPEC §3–6, §12 variant (c), §15):
//! `no_std` + `alloc`, the part of the guardian that stays native in the guardian PD.
//!
//! The guardian owns the spaces: it checks tickets and policies (through a [`Policy`] — Biscuit
//! and Cedar live in `uno-policy`, natively or as a wasm module), runs ops through an
//! [`OpRunner`], checks their diffs and invariants and commits the journal. A host gives it a
//! [`Store`], an [`OpRunner`], an [`Upstream`] (`/v1/run`), a [`Clock`] and a [`Policy`], and
//! feeds it transport-agnostic [`Request`]s through [`Guardian::handle`] (or a queue of them
//! through [`Guardian::handle_queue`]: one durability wait for all — group commit).
//!
//! - [`store`] — the [`Store`] trait (KV with CAS) and [`Store::batch`]: one commit, all or
//!   nothing; [`MemStore`] keeps spaces in memory and hands each commit to a [`JournalSink`].
//! - [`sink`] — [`JournalSink`]: `append(batch) -> lsn`, `flush(lsn)`, `replay()`.
//! - [`batch`] — the batch encoding (version 1) a sink stores.
//! - [`kv`] — KV as a view of a space (`kv:<account>`, version = journal position).
//! - [`engine`] — the commit protocol; [`api`] — the HTTP API as a function; [`ops`] — op
//!   declarations and the «writes only what it declared» check; [`policy`] — the [`Policy`]
//!   trait and its wire messages.
//!
//! Single writer: requests to one space run one at a time (a per-space lock); the commit
//! protocol is safe against a crash at any step (roll-forward) and a second writer (CAS on the
//! head). An answer leaves only when everything it shows is durable (§12 visibility rule).

#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

pub mod api;
pub mod batch;
pub mod engine;
pub mod kv;
pub mod ops;
pub mod owners;
pub mod lru;
pub mod names;
pub mod policy;
pub mod rules;
pub mod sink;
pub mod store;
pub mod sync;
pub mod time;
pub mod vouch;

#[cfg(kani)]
mod proofs;

pub use api::{ApiError, Request, Response, space_of};
pub use policy::{CompileError, Effective, MsgPolicy, Policy, PolicyId, Resource, RowRules, Ticket, TicketCache, TicketCheck, TicketError};
pub use rules::RowRule;
pub use sink::{JournalRead, JournalSink, Lsn, MemSink, NoSink, Replay, SnapBytes, SnapSource, SnapshotRead};
pub use store::{Batch, BatchResult, FREE_ROOM, Fill, Footprint, Growth, KEY_COST, Limits, MemStore, Store, StoreError, StoreResult, Write};

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use serde_json::Value;

/// The guardian's clock.
pub trait Clock {
    /// Milliseconds since the Unix epoch: the journal's `at`, ticket checks, the `time` of answers.
    fn now_ms(&self) -> u64;
    /// A clock for timers (deadlines, backoff, pings): monotonic, never jumps when the wall clock
    /// is learned or corrected. Default: the same reading.
    fn mono_ms(&self) -> u64 {
        self.now_ms()
    }
    /// Whether [`Clock::now_ms`] is wall time. A node without a clock of its own says `false`
    /// until it has learned one; the guardian then refuses requests (`503 no_clock`) rather than
    /// write a wrong `at` or judge an expiry against nothing. Default: `true`.
    fn wall_known(&self) -> bool {
        true
    }
    /// A wall-clock reading from a trusted peer — the gateway's `x-uno-now` on the data link
    /// (the link is authenticated; a peer that can set the clock can vouch anything anyway).
    /// Default: ignored (hosts have their own clock).
    fn learn_unix_ms(&self, _unix_ms: u64) {}
}

impl<T: Clock + ?Sized> Clock for Box<T> {
    fn now_ms(&self) -> u64 {
        (**self).now_ms()
    }
    fn mono_ms(&self) -> u64 {
        (**self).mono_ms()
    }
    fn wall_known(&self) -> bool {
        (**self).wall_known()
    }
    fn learn_unix_ms(&self, unix_ms: u64) {
        (**self).learn_unix_ms(unix_ms)
    }
}

/// Why running code failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The executor is unreachable or overloaded: `503 unavailable`, retry with the same id.
    Unavailable(String),
    /// The code did not build, threw, or answered the wrong shape: `422 op_failed`.
    Failed(String),
}

/// Runs an op cell: `lang` + the wrapped `code` (see [`ops::wrap_js`]; its hash `code_hash` is
/// Spark's `sha256:<hex>` of `<lang>\n<code>`) on `input` = `{args, rows, me}`. Returns the
/// cell's JSON answer: `{ok: true, set}`, or `{ok: false, error: "check_failed" | "op_failed",
/// message}`. Pure: the cell gets no network and no data beyond `input`.
pub trait OpRunner {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError>;
}

/// What the code of `POST /v1/run` answered. The guardian passes it on as is: any status, the
/// function's headers (except hop-by-hop ones and CORS, which are the guardian's), the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamReply {
    pub status: u16,
    /// Used when `headers` has no `content-type`.
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Executes user code for `POST /v1/run`: a Spark-style module (`export default { fetch }`) that
/// receives one POST whose JSON body is `body` = `{input, ticket, api}` and answers a Response.
/// The function's answer, whatever its status, is `Ok`; code that does not build, throws, runs
/// out of budget or answers something that is not a Response is `Err(RunError::Failed)`
/// (`422 op_failed`).
/// The code's own `fetch` calls to URLs under `api` (`<base>/v1/...`) are answered in-process
/// by `loopback` (the guardian's [`Guardian::handle`]; give it the path without the base, e.g.
/// `/v1/spaces/bank:main/query`, and the code's headers).
pub trait Upstream {
    fn run(&self, lang: &str, code: &str, body: &[u8], loopback: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError>;
}

// Boxed executors, so a host can pick one at start (Spark, the embedded interpreter, a mock).
impl<T: OpRunner + ?Sized> OpRunner for Box<T> {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError> {
        (**self).run(lang, code_hash, code, input)
    }
}

impl<T: Upstream + ?Sized> Upstream for Box<T> {
    fn run(&self, lang: &str, code: &str, body: &[u8], loopback: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        (**self).run(lang, code, body, loopback)
    }
}

impl<T: OpRunner + ?Sized> OpRunner for Arc<T> {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError> {
        (**self).run(lang, code_hash, code, input)
    }
}

impl<T: Upstream + ?Sized> Upstream for Arc<T> {
    fn run(&self, lang: &str, code: &str, body: &[u8], loopback: &dyn Fn(&Request) -> Response) -> Result<UpstreamReply, RunError> {
        (**self).run(lang, code, body, loopback)
    }
}

/// Static configuration of a guardian (the root key of tickets belongs to the [`Policy`]).
#[derive(Debug, Clone)]
pub struct Config {
    /// The guardian's own base URL (without `/v1`) as code run by `/v1/run` should call it;
    /// `api` in the code's input is this plus `/v1`. `None`: taken from the request's `Host` /
    /// `X-Forwarded-Proto`.
    pub public_url: Option<String>,
    /// At most this many of the last journal entries of each space stay in the store, and with
    /// them the retry ids of those entries (docs/M6_LITE.md). 0: all of them, forever.
    pub history: u64,
    /// The node's budget of entries held over all its spaces: a space's window is this divided
    /// by the number of spaces, between `history_min` and `history`. 0: no budget.
    pub history_total: u64,
    /// The smallest window a space gets from the budget.
    pub history_min: u64,
    /// The window of a KV space (`kv:<account>`), outside the budget: its journal answers no
    /// `log` or `verify` anyone reads; it holds the retry ids of the account's last writes (and
    /// what a copy keeper catching up needs). 0: the shared window, as other spaces.
    pub history_kv: u64,
    /// The node's budget of history in bytes of the view, as its ceiling counts them (key +
    /// value + [`KEY_COST`] of each journal entry and retry id held), over all its spaces, KV ones
    /// included: a space holds its share (the budget divided by the number of spaces) at most,
    /// but never fewer than `history_min` entries (`history_kv_min` for a KV space), and never
    /// more than its window in entries. 0: no budget in bytes, only the windows in entries
    /// ([`Config::default`]; a node's default is 1/8 of its room, [`Config::for_node`];
    /// docs/DATA_MEMORY.md, `SPARK_GUARDIAN_HISTORY_BUDGET`).
    pub history_bytes: u64,
    /// The fewest entries a KV space keeps under `history_bytes` (its retries are recognised
    /// within at least this many of the account's last writes).
    pub history_kv_min: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { public_url: None, history: engine::HISTORY, history_total: engine::HISTORY_TOTAL, history_min: engine::HISTORY_MIN, history_kv: engine::HISTORY_KV, history_bytes: 0, history_kv_min: engine::HISTORY_KV_MIN }
    }
}

impl Config {
    /// A node's defaults: the
    /// history budget [`engine::HISTORY_BUDGET`] (1/8) of the room its ceiling leaves the view
    /// (`room`, [`Limits::heap`]; 0 — no ceiling — no budget), still at least
    /// [`engine::HISTORY_MIN`] entries a space and [`engine::HISTORY_KV_MIN`] a KV space; the KV
    /// window by the guardian's heap in bytes ([`engine::history_kv_for_heap`]: 16 under 1 GiB,
    /// else 64). [`Config::default`] is the node without a heap: no budget, KV window 64.
    pub fn for_node(heap: u64, room: u64) -> Config {
        Config::for_build(engine::HISTORY_BUDGET, None, heap, room)
    }

    /// A node's configuration with the build's knobs (`SPARK_GUARDIAN_HISTORY_BUDGET` as
    /// `budget`, `SPARK_GUARDIAN_HISTORY_KV` as `kv`, `None` — unset) over [`Self::for_node`]. With
    /// the budget off (`0`/`off`) and `kv` unset the KV window is [`engine::HISTORY_KV`]: the one
    /// switch gives back the node as before 11.11 (the KV window of 16 goes with the budget).
    pub fn for_build(budget: engine::HistoryBudget, kv: Option<u64>, heap: u64, room: u64) -> Config {
        let kv_default = if budget == engine::HistoryBudget::Off { engine::HISTORY_KV } else { engine::history_kv_for_heap(heap) };
        Config { history_bytes: budget.bytes(room), history_kv: kv.unwrap_or(kv_default), ..Config::default() }
    }
}

pub struct Guardian<S, R, U, C, P> {
    pub store: S,
    pub runner: R,
    pub upstream: U,
    pub clock: C,
    pub policy: P,
    pub config: Config,
    /// One lock per space: requests to a space run one at a time (single writer, and readers
    /// never see a commit half-way). `/v1/run` holds none, so its code can call back in.
    locks: sync::Mutex<BTreeMap<String, Arc<sync::Mutex<()>>>>,
    /// Spaces sharing the history budget (KV spaces have their own window): counted on the first
    /// need (or by [`Guardian::compact_all`] at start), one more at every genesis.
    /// [`engine::SPACES_UNKNOWN`] until counted.
    spaces: core::sync::atomic::AtomicU64,
    /// All spaces, KV ones included (the history budget in bytes shares among them), counted as
    /// `spaces` is.
    all_spaces: core::sync::atomic::AtomicU64,
    /// The history each space holds in the store, in bytes as the ceiling counts them (journal
    /// entries and retry ids), for the spaces measured since start (with `history_bytes` only):
    /// measured on the first need, then moved by each batch applied; dropped on a batch not
    /// applied (measured again).
    held: sync::Mutex<BTreeMap<String, u64>>,
    /// Stored records refused by [`api::stored_fits`] (each read counts): the requests that met
    /// one were answered `500 store_unreadable`.
    unreadable: core::sync::atomic::AtomicU64,
}

impl<S: Store, R: OpRunner, U: Upstream, C: Clock, P: Policy> Guardian<S, R, U, C, P> {
    pub fn new(store: S, runner: R, upstream: U, clock: C, policy: P, config: Config) -> Self {
        Guardian { store, runner, upstream, clock, policy, config, locks: sync::Mutex::default(), spaces: core::sync::atomic::AtomicU64::new(engine::SPACES_UNKNOWN), all_spaces: core::sync::atomic::AtomicU64::new(engine::SPACES_UNKNOWN), held: sync::Mutex::default(), unreadable: core::sync::atomic::AtomicU64::new(0) }
    }

    /// How many reads of a stored record were refused as over [`api::stored_fits`] since start.
    pub fn unreadable(&self) -> u64 {
        self.unreadable.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn space_lock(&self, space: &str) -> Arc<sync::Mutex<()>> {
        let mut g = self.locks.lock();
        g.entry(space.to_string()).or_default().clone()
    }
}
