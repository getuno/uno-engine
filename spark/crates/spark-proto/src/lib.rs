// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark wire protocol (docs/S1_DESIGN.md §3–§5).
//!
//! The same types are used by the cell (seL4 PD or `spark-native`, `no_std`) and by the
//! gateway (`spark-gw`, std). Host calls carry raw bytes only: anything structured (JSON
//! options, HTTP heads) is parsed by the gateway, never by the cell runtime. Components
//! (wasi:http, docs/COMPONENTS.md) are the exception that proves it: their HTTP heads travel as
//! the typed [`ReqHead`] / [`RespHead`] (postcard), so the cell still never parses JSON.
#![no_std]
#![cfg_attr(kani, feature(stmt_expr_attributes, proc_macro_hygiene))]

extern crate alloc;

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

pub mod cont;
pub mod mbox;
pub mod deploys;
pub mod sync;
pub mod coming;
pub mod report;
pub mod evict;
pub mod json;
pub mod store;

#[cfg(kani)]
mod kani_proofs;
#[cfg(any(kani, test))]
mod kani_ref;

pub const PROTO_VERSION: u16 = 1;

/// 8-byte marker a cell system sends once, before its first frame, so the gateway can resync past
/// boot/loader noise on a shared serial transport (docs/S1D_E2E.md §4). The native sim sends it too.
pub const PREAMBLE: [u8; 8] = *b"SPRKSYS\n";
/// Frames bigger than this are rejected by the decoder (bodies above it go in chunks, S2).
pub const MAX_FRAME: usize = 16 << 20;

/// Most entries a list of pairs holds: the headers of an HTTP head ([`ReqHead`], [`RespHead`]),
/// the public variables of an invocation (`env`), the counters of a [`Frame::StatsReply`].
///
/// A rule of the decoders, not of the bytes: a longer list is refused as malformed, and no memory
/// is taken for it. Without the rule two bytes on the wire (a pair of empty strings) buy 48 bytes
/// of heap, twice that while the vector grows — a cell's 1 MiB mailbox was worth the cell
/// manager's whole 32 MiB heap (docs/FUZZING.md, findings 13 and 14).
///
/// Whoever builds such a list keeps to the limit before encoding: the cell runtime (`fields` of
/// `wasi:http`, `MAX_FIELD_ENTRIES` in `spark-core` is this constant), the gateway (request
/// headers: 431; variables: refused at deploy; response headers of a fetch: `TooLarge`).
pub const MAX_PAIRS: usize = 256;

/// `deserialize_with` of every list of pairs: at most [`MAX_PAIRS`] entries.
mod pairs {
    use super::MAX_PAIRS;
    use alloc::vec::Vec;
    use core::fmt;
    use core::marker::PhantomData;
    use serde::de::{Deserialize, Deserializer, Error, SeqAccess, Visitor};

    /// A list of at most [`MAX_PAIRS`] entries.
    pub fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        at_most::<MAX_PAIRS, D, T>(d)
    }

    /// An entry's log lines: at most [`super::EDGE_LOG_LINES`] (the manager keeps no more). Inside
    /// a list of up to `MAX_PAIRS` logs, a bound of `MAX_PAIRS` would let one frame hold 65 536
    /// lines of 32 bytes each, 16 times the input they took (GAPS Z1 fuzzing, 10.11).
    pub fn log_lines<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        at_most::<{ super::EDGE_LOG_LINES }, D, T>(d)
    }

    /// The deploys a system holds: at most [`super::SYNC_HELD_MAX`].
    pub fn held<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        at_most::<{ super::SYNC_HELD_MAX }, D, T>(d)
    }

    fn at_most<'de, const N: usize, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        struct Bounded<const N: usize, T>(PhantomData<T>);

        impl<'de, const N: usize, T: Deserialize<'de>> Visitor<'de> for Bounded<N, T> {
            type Value = Vec<T>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "a list of at most {N} entries")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
                // postcard has read the count before the first entry: a list that claims more is
                // refused here, with nothing allocated. (No hint: the claim is larger than the
                // input; the entries are counted as they come.)
                let claimed = seq.size_hint().unwrap_or(0);
                if claimed > N {
                    return Err(A::Error::invalid_length(claimed, &self));
                }
                // Cap initial reservation to <= 4 KiB so a truncated frame cannot buy
                // hundreds of KiB from a claimed count before its first element is read;
                // round down to a power of two so Vec doubling hits power-of-two bounds cleanly.
                let cautious = (4096 / core::mem::size_of::<T>().max(1)).max(1);
                let pow2 = 1usize << (usize::BITS - 1 - cautious.leading_zeros());
                let mut out = Vec::with_capacity(claimed.min(pow2));
                while let Some(entry) = seq.next_element()? {
                    if out.len() == N {
                        return Err(A::Error::invalid_length(N + 1, &self));
                    }
                    out.push(entry);
                }
                Ok(out)
            }
        }

        d.deserialize_seq(Bounded::<N, T>(PhantomData))
    }
}

/// Error codes returned to the guest as negative `i64` (ABI `spark` v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrCode {
    NotFound,
    BadArg,
    Denied,
    Limit,
    TooLarge,
    Timeout,
    Unavailable,
    Conflict,
    Internal,
}

impl ErrCode {
    pub const fn code(self) -> i64 {
        match self {
            ErrCode::NotFound => -1,
            ErrCode::BadArg => -2,
            ErrCode::Denied => -3,
            ErrCode::Limit => -4,
            ErrCode::TooLarge => -5,
            ErrCode::Timeout => -6,
            ErrCode::Unavailable => -7,
            ErrCode::Conflict => -8,
            ErrCode::Internal => -9,
        }
    }
    pub const fn from_code(c: i64) -> Option<ErrCode> {
        Some(match c {
            -1 => ErrCode::NotFound,
            -2 => ErrCode::BadArg,
            -3 => ErrCode::Denied,
            -4 => ErrCode::Limit,
            -5 => ErrCode::TooLarge,
            -6 => ErrCode::Timeout,
            -7 => ErrCode::Unavailable,
            -8 => ErrCode::Conflict,
            -9 => ErrCode::Internal,
            _ => return None,
        })
    }
}

/// One host call made by guest code. Identity (tenant, spark) is NOT part of the call:
/// the gateway knows it from the invocation id it issued.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostCall {
    KvGet { ns: Vec<u8>, key: Vec<u8> },
    /// `opts`: JSON `{"ttl": seconds, "if_version": n}`, both optional.
    KvPut { ns: Vec<u8>, key: Vec<u8>, value: Vec<u8>, opts: Vec<u8> },
    KvDelete { ns: Vec<u8>, key: Vec<u8> },
    /// `opts`: JSON `{"prefix": "...", "cursor": "...", "limit": n}`.
    KvList { ns: Vec<u8>, opts: Vec<u8> },
    KvIncr { ns: Vec<u8>, key: Vec<u8>, delta: i64 },
    StorageGet { path: Vec<u8> },
    StoragePut { path: Vec<u8>, data: Vec<u8>, content_type: Vec<u8> },
    StorageDelete { path: Vec<u8> },
    /// `opts`: JSON `{"prefix": "...", "cursor": "...", "limit": n}`.
    StorageList { opts: Vec<u8> },
    /// `opts`: JSON `{"method": "GET"|"PUT", "ttl": seconds}`.
    StorageUrl { path: Vec<u8>, opts: Vec<u8> },
    /// `params`: JSON array.
    DbQuery { db: Vec<u8>, sql: Vec<u8>, params: Vec<u8> },
    /// `stmts`: JSON `[{"sql": "...", "params": [...]}, ...]`, one transaction.
    DbBatch { db: Vec<u8>, stmts: Vec<u8> },
    /// `req`: JSON, OpenAI chat-completions subset.
    AiChat { req: Vec<u8> },
    /// `head`: JSON `{"method","url","headers":[[k,v],...]}`.
    Fetch { head: Vec<u8>, body: Vec<u8> },
    EnvGet { name: Vec<u8> },
    SecretEq { name: Vec<u8>, data: Vec<u8> },
    /// `alg`: "sha256".
    SecretHmac { name: Vec<u8>, alg: Vec<u8>, data: Vec<u8> },
    /// `wasi:http/outgoing-handler` of a component: same gateway path as `Fetch` (SSRF guard,
    /// secret placeholders, limits), typed head. `timeout_ms` (from `request-options`) can only
    /// shorten the wall budget. Answered with [`HostReply::HttpResp`].
    HttpFetch { head: ReqHead, body: Vec<u8>, timeout_ms: Option<u64> },
    /// Let `us` pass without running (WASI sleep / `poll` on a clock) when the cell has no timer of
    /// its own (seL4 cell, S1-D): the gateway waits, capped by what is left of the wall budget, and
    /// answers `Unit`. Waiting, not CPU, on both sides.
    Sleep { us: u64 },
    /// Start a component's `wasi:http` request without waiting for it (docs/PARALLEL_FETCH_PLAN.md,
    /// option C): the same gateway path and checks as [`HostCall::HttpFetch`], run up to the
    /// moment the request is sent; the answer is collected with [`HostCall::FetchWait`]. Answered
    /// with [`HostReply::Int`] (the request's id, unique within the invocation) or a refusal
    /// (SSRF, secrets, the plan's subrequests, more requests in flight than the plan allows).
    /// Counts as a subrequest at start. An old gateway cannot decode it: the cell then falls
    /// back to `HttpFetch`.
    FetchStart { head: ReqHead, body: Vec<u8>, timeout_ms: Option<u64> },
    /// Wait for the first of `ids` to finish, at most `timeout_ms` (and never past the wall
    /// budget): [`HostReply::FetchDone`] for it, or [`HostReply::Unit`] when the time passed with
    /// nothing done. `timeout_ms: 0` is a probe that does not wait.
    FetchWait { ids: Vec<u32>, timeout_ms: u64 },
    /// The guest dropped the future of a started request without taking its answer: forget it.
    /// Answered with `Unit`. (Implicit at the end of the invocation.)
    FetchDrop { id: u32 },
    /// `space.query` (WIT `uno:spark/space`): `req` is the JSON of `POST /v1/spaces/{space}/query`.
    /// Answered with `Bytes`: the Guardian's JSON, its refusals included (`{"error", ...}`).
    /// `ticket`: the user's ticket the call is made with — the bare bearer value (no `Bearer `) —
    /// put there by the cell's side (an explicit ticket for this one call, else the
    /// `Authorization` of the request being served, else `None`); at most [`SPACE_TICKET_MAX`]
    /// bytes, more is `Denied`. The host passes it to the Guardian as `x-uno-ticket` on both routes
    /// (gateway, node-local); it is never logged.
    SpaceQuery { space: Vec<u8>, req: Vec<u8>, ticket: Option<Vec<u8>> },
    /// `space.op`: `req` is the JSON of `POST /v1/spaces/{space}/op`; `ticket` as in `SpaceQuery`.
    SpaceOp { space: Vec<u8>, req: Vec<u8>, ticket: Option<Vec<u8>> },
    /// `space.head`; `ticket` as in `SpaceQuery`.
    SpaceHead { space: Vec<u8>, ticket: Option<Vec<u8>> },
}

/// The longest `ticket` a `Space*` host call may carry (bytes); longer → `Denied`, not a panic.
pub const SPACE_TICKET_MAX: usize = 4096;

/// HTTP request head for components: `url` is absolute (`scheme://authority/path?query`), header
/// names lowercase, values UTF-8 (the runtime refuses anything else at `fields` construction).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReqHead {
    pub method: alloc::string::String,
    pub url: alloc::string::String,
    /// At most [`MAX_PAIRS`].
    #[serde(deserialize_with = "pairs::deserialize")]
    pub headers: Vec<(alloc::string::String, alloc::string::String)>,
}

/// HTTP response head for components.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespHead {
    pub status: u16,
    /// At most [`MAX_PAIRS`].
    #[serde(deserialize_with = "pairs::deserialize")]
    pub headers: Vec<(alloc::string::String, alloc::string::String)>,
}

/// Postcard bytes of a head. Used for the `head` of `INVOKE` and `RESPONSE` when the Spark is a
/// component (the gateway knows which kind it deployed); core modules keep JSON heads.
pub fn head_to_bytes<T: Serialize>(h: &T) -> Vec<u8> {
    postcard::to_allocvec(h).expect("postcard encode into Vec cannot fail")
}

/// Inverse of [`head_to_bytes`]; `None` on malformed input (never panics).
pub fn head_from_bytes<'a, T: Deserialize<'a>>(b: &'a [u8]) -> Option<T> {
    postcard::from_bytes(b).ok()
}

/// Coarse class of a host call, for per-invocation limits and metering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpClass {
    KvRead,
    KvWrite,
    Storage,
    Db,
    Ai,
    Fetch,
    Local,
}

impl HostCall {
    pub fn class(&self) -> OpClass {
        match self {
            // Space calls are metered as KV operations: the tariff counts them where it counts KV.
            HostCall::KvGet { .. } | HostCall::KvList { .. } | HostCall::SpaceQuery { .. } | HostCall::SpaceHead { .. } => OpClass::KvRead,
            HostCall::KvPut { .. } | HostCall::KvDelete { .. } | HostCall::KvIncr { .. } | HostCall::SpaceOp { .. } => OpClass::KvWrite,
            HostCall::StorageGet { .. }
            | HostCall::StoragePut { .. }
            | HostCall::StorageDelete { .. }
            | HostCall::StorageList { .. }
            | HostCall::StorageUrl { .. } => OpClass::Storage,
            HostCall::DbQuery { .. } | HostCall::DbBatch { .. } => OpClass::Db,
            HostCall::AiChat { .. } => OpClass::Ai,
            HostCall::Fetch { .. } | HostCall::HttpFetch { .. } | HostCall::FetchStart { .. } => OpClass::Fetch,
            HostCall::EnvGet { .. }
            | HostCall::SecretEq { .. }
            | HostCall::SecretHmac { .. }
            | HostCall::Sleep { .. }
            | HostCall::FetchWait { .. }
            | HostCall::FetchDrop { .. } => OpClass::Local,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostReply {
    Unit,
    Int(i64),
    Bytes(Vec<u8>),
    /// Response of `fetch`: head JSON `{"status", "headers"}` + raw body.
    Http { head: Vec<u8>, body: Vec<u8> },
    /// Response of [`HostCall::HttpFetch`].
    HttpResp { head: RespHead, body: Vec<u8> },
    /// [`HostCall::FetchWait`]: request `id` finished, with its response or the refusal it ran into.
    FetchDone { id: u32, result: Result<(RespHead, Vec<u8>), ErrCode> },
}

pub type HostResult = Result<HostReply, ErrCode>;

/// How an invocation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Ok,
    /// Guest trapped (panic, unreachable, out-of-bounds) or did not export `spark_handle`.
    Trap,
    CpuLimit,
    WallLimit,
    /// Linear memory limit hit.
    Oom,
    /// Guest returned without calling `respond`.
    NoResponse,
    Cancelled,
    /// The cell system had no cell for the invocation (memory, per-deploy cell cap, unknown
    /// deploy): nothing ran. Remote cells only.
    Unavailable,
}

/// Per-invocation numbers the cell reports in `DONE` (metering input).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Time guest code (and our host-function glue) was running, excluding host-call waits.
    pub cpu_us: u64,
    pub wall_us: u64,
    /// Time spent waiting for host calls (KV, AI, fetch, ...): not billed as CPU.
    pub io_wait_us: u64,
    /// Start-up before guest code runs (instance creation), excluding host-call waits. Not part
    /// of `cpu_us` and not under the tariff CPU limit: it has its own bound,
    /// [`START_ALLOWANCE_US`]. See [`Usage::start_cpu_us`].
    pub instantiate_us: u64,
    /// Guest initializer (`_initialize`: language runtime start-up), included in `cpu_us`. Goes
    /// away with deploy-time snapshots (S2).
    pub init_us: u64,
    pub hostcalls: u32,
    pub mem_peak_bytes: u64,
    pub log_bytes: u32,
    /// CPU of the whole cell during the invocation as the seL4 kernel measured it (scheduling
    /// context consumption: runtime, instantiation, frame handling, guest), stamped by the broker
    /// over whatever the cell wrote. The cell cannot lower it. 0 for an in-process cell.
    pub cell_cpu_us: u64,
}

impl Usage {
    /// CPU of the start-up (cold start): everything the invocation ran before guest code. It is
    /// kept apart from `cpu_us`, the customer's figure, and whether it is charged is the
    /// gateway's one switch (docs/S1_DESIGN.md §2.3). A seL4 cell: the kernel's figure for the
    /// whole cell minus the guest's (runtime start on a cold cell, instance creation, frame
    /// handling). In-process: instance creation by the monotonic clock.
    pub fn start_cpu_us(&self) -> u64 {
        if self.cell_cpu_us > 0 { self.cell_cpu_us.saturating_sub(self.cpu_us) } else { self.instantiate_us }
    }
}

/// CPU allowance (µs) for the start-up of one invocation — runtime start in a cold cell and
/// instance creation, i.e. everything before guest code — in every executor: the native gateway,
/// `spark-cell-sim` and the seL4 cell (docs/S1_DESIGN.md §2.3). The tariff CPU limit
/// ([`InvokeLimits::cpu_us`]) counts from the first instruction of guest code; start-up is not
/// part of it, but it is bounded by this: a module whose start-up never ends (a wasm `start`
/// function that loops) is stopped with `Outcome::CpuLimit` when it has used this much. The one
/// constant: `spark-core` checks it on every epoch tick, and the cell manager's kernel backstop
/// (`cell-system/manager/engine.c`) kills a cell whose whole invocation passes limit + this.
pub const START_ALLOWANCE_US: u64 = 4_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvokeLimits {
    /// Guest CPU, counted from the start of guest code (start-up: [`START_ALLOWANCE_US`]).
    pub cpu_us: u64,
    pub wall_us: u64,
    pub mem_bytes: u64,
}

/// What an uploaded artifact is (docs/S1D_E2E.md §3): the cell maps code read+execute and a
/// bundle read-only, execute-never.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactKind {
    /// Precompiled core module (`.cwasm`, ABI `spark` v1 + WASI preview 1).
    Module,
    /// Precompiled component (`.cwasm`, WASI 0.2 + `uno:spark`).
    Component,
    /// File bundle of a version, serialized by `spark_core::vfs::Bundle::to_blob`.
    Bundle,
}

/// Timings of one invocation measured inside the cell system by the trusted side (broker and
/// cell manager), sent before `Done`. Durations only: the system's clock is not the gateway's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// Cell slot the invocation ran in.
    pub cell: u32,
    /// The manager created the cell for this invocation (no warm cell of the deploy was idle).
    pub cold: bool,
    /// `INVOKE` complete in the broker → handed to the cell (includes `acquire_us`).
    pub dispatch_us: u64,
    /// Manager: find a warm cell, or create one (address space, threads, budgets, mappings).
    pub acquire_us: u64,
    /// Handed to the cell → `DONE` from the cell (runtime start on a cold cell, instantiation,
    /// guest, host-call waits).
    pub in_cell_us: u64,
    /// Host calls forwarded, and their total round trip as the broker sees it (frame out to the
    /// gateway → result back: transport + the gateway executing the call).
    pub hostcalls: u32,
    pub hostcall_broker_us: u64,
    /// Bytes of untyped memory the cell holds (kernel objects, page tables, private pages).
    pub cell_mem_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// gw → cell. `deploy` names a deploy registered with [`Frame::Deploy`] (tenant, signed
    /// artifact, bundle); the cell system runs it in a cell of that deploy only. `seed` keys the
    /// guest's `random_get`, `realtime_ns` is the gateway wall clock (ns since the Unix epoch), `env`
    /// the Spark's public variables — never secrets.
    Invoke {
        deploy: u64,
        limits: InvokeLimits,
        seed: [u8; 32],
        realtime_ns: u64,
        /// At most [`MAX_PAIRS`].
        #[serde(deserialize_with = "pairs::deserialize")]
        env: Vec<(Vec<u8>, Vec<u8>)>,
        head: Vec<u8>,
        body: Vec<u8>,
    },
    /// cell → gw.
    HostCall { call_id: u32, call: HostCall },
    /// gw → cell.
    HostCallResult { call_id: u32, result: HostResult },
    /// cell → gw. Head JSON `{"status", "headers"}`.
    Response { head: Vec<u8>, body: Vec<u8> },
    /// cell → gw.
    Log { level: u8, text: Vec<u8> },
    /// cell → gw.
    Done { outcome: Outcome, usage: Usage },
    /// gw → cell (wall limit, client gone).
    Cancel,

    // --- Remote cell system (seL4, docs/S1D_E2E.md). Invocation frames above keep their meaning;
    // the broker stamps the invocation id on everything a cell sends.
    /// system → gw, first frame on a new link. `system` is a human-readable label (arch, kernel).
    Hello { system: Vec<u8>, max_cells: u32 },
    /// gw → system: an artifact of `len` bytes follows in [`Frame::ArtifactChunk`]s. `hash` is its
    /// SHA-256, checked by the cell manager over the bytes it stored. `sig`: the signed manifest of
    /// a deploy that names these bytes (`spark-manifest` envelope: key id | ed25519 signature |
    /// manifest, [`SIGNED_LEN`] bytes; docs/ARTIFACT_SIGNING.md §4). The cell manager verifies it
    /// before it takes a single chunk; an empty `sig` (the unsigned S1-D form) is refused.
    Artifact { hash: [u8; 32], len: u64, kind: ArtifactKind, sig: Vec<u8> },
    /// gw → system. Chunks arrive in order, without gaps.
    ArtifactChunk { hash: [u8; 32], offset: u64, data: Vec<u8> },
    /// system → gw: the artifact is stored and its hash verified, or why not.
    ArtifactStored { hash: [u8; 32], error: Option<Vec<u8>> },
    /// gw → system, the unsigned S1-D form: refused by every executor since artifacts are signed
    /// (answer: `Deployed` with an error). Kept so an old gateway gets that answer, not a decode
    /// failure; use [`Frame::DeploySigned`].
    Deploy {
        deploy: u64,
        tenant: u64,
        code: [u8; 32],
        bundle: Option<[u8; 32]>,
        mem_bytes: u64,
        max_cells: u32,
        warm_max: u32,
        idle_ms: u32,
    },
    /// system → gw.
    Deployed { deploy: u64, error: Option<Vec<u8>> },
    /// gw → system: destroy the deploy's cells and forget it.
    Undeploy { deploy: u64 },
    /// cell → gw: trap or start-up error text for the customer's own log, before `Done`.
    Error { text: Vec<u8> },
    /// cell → gw: what the cell's runtime spent before it could run this invocation (engine,
    /// artifact load and link on a cold cell; 0 when warm), and its heap high-water mark.
    CellInfo { runtime_init_us: u64, heap_bytes: u64 },
    /// system → gw, before `Done`.
    Trace(Trace),
    /// gw → system: counters of the broker and the cell manager.
    Stats,
    /// system → gw.
    StatsReply {
        /// At most [`MAX_PAIRS`].
        #[serde(deserialize_with = "pairs::deserialize")]
        items: Vec<(Vec<u8>, u64)>,
    },
    // --- Variants are only ever added at the end: postcard numbers them in order.
    /// gw → system: app `app` of `tenant` runs what the signed manifest `signed` names — its code
    /// and, if it names one, its file bundle, both staged before with [`Frame::Artifact`]. The cell
    /// manager verifies the signature again, takes the code and bundle hashes from the manifest
    /// (the gateway does not get to pair them), refuses a manifest of another app or account and
    /// one older than the app's last deploy. Cells of a deploy never run another deploy.
    /// `mem_bytes`: memory ceiling of one cell (runtime + guest); `max_cells`: cells of this deploy
    /// alive at once (= tariff concurrency); `warm_max` idle cells kept warm; `idle_ms`: the warm
    /// cell is evicted after this long without a request ([`evict::IDLE_NEVER`]: never — and the
    /// shorter it is, the earlier the cell goes when the machine runs out of memory). Answer:
    /// `Deployed`.
    DeploySigned { deploy: u64, tenant: u64, app: Vec<u8>, signed: Vec<u8>, mem_bytes: u64, max_cells: u32, warm_max: u32, idle_ms: u32 },
    /// gw → system: the gateway would like the warm cell of `deploy` gone (docs/EVICTION.md). A
    /// hint: an idle cell is destroyed and its memory returned, a cell serving a request is left
    /// alone, and the deploy stays — its next request starts a cold cell. No answer. The cell
    /// system evicts idle cells by itself (`idle_ms` of the deploy, [`evict`]); nothing depends on
    /// this frame being sent.
    Evict { deploy: u64 },
    /// gw → system, only to a system whose `Hello` label carries [`CAP_OFFER`]
    /// (docs/SHARED_RUNTIME.md): "do you have this artifact?" before uploading it — the same
    /// fields as [`Frame::Artifact`], checked the same way (the signed manifest must name these
    /// bytes in this role), and no chunks follow. Answer: `ArtifactStored { error: None }` (stored,
    /// nothing to send), `ArtifactStored { error: Some }` (refused), or [`Frame::ArtifactWanted`]
    /// (then upload it with `Artifact` + chunks as always). Shared language runtimes are tens of
    /// MiB: a gateway that restarts does not send them again.
    ArtifactOffer { hash: [u8; 32], len: u64, kind: ArtifactKind, sig: Vec<u8> },
    /// system → gw: the answer to an [`Frame::ArtifactOffer`] the system does not have.
    ArtifactWanted { hash: [u8; 32] },
    /// gw → system, only to a system whose `Hello` label carries [`CAP_GUARDIAN`]: one request
    /// for the guardian PD (Uno Foundation data service, M1_SPEC §16): the gateway's `space.*`
    /// host calls, the console's internal calls. The broker passes it on unread (`K_GUARDIAN_REQ`
    /// of spark-bmsg, payload = this frame); the wire id is the request id and comes back in the
    /// answer. `head`: JSON `{"method","path","query","headers":[[name,value]…]}` — the request
    /// line of host N's internal entry (`/internal/space/{space}/{query|op|head}`) as the HTTP
    /// backend would send it, the gateway's `X-Uno-*` vouching headers included; no
    /// `Authorization`: the link itself is the gateway's credential. `body`: the request body.
    /// Answer: [`Frame::GuardianResp`] with the same id, or `Done { Unavailable }` from the broker
    /// when there is no guardian PD or it is not ready.
    GuardianReq { head: Vec<u8>, body: Vec<u8> },
    /// system → gw: the guardian's answer to [`Frame::GuardianReq`] with this id. `head`: JSON
    /// `{"status","headers":[[name,value]…]}`; `body`: the answer body. A refusal of the guardian
    /// (4xx with `{"error"}`) is an answer for the app, as over HTTP.
    GuardianResp { head: Vec<u8>, body: Vec<u8> },
    /// Both ways, only with [`CAP_REPL`]: one segment of a byte stream between the data service's
    /// node (host N, on the cell system: the storage PD's replicator) and its copy keeper
    /// (`uno-repl-recv`, on the gateway's side of the link). The bytes are uno-repl's own
    /// authenticated link records (`uno-repl` `link.rs`): neither the broker nor the gateway reads
    /// them; the gateway opens one TCP connection to the keeper per `conn` and copies bytes both
    /// ways. The first frame of an unknown `conn` opens it; `data` empty closes it (either side).
    /// The wire id is 0.
    Repl { conn: u32, data: Vec<u8> },
    /// gw → system, only to a system whose `Hello` label carries [`CAP_EDGE`] (docs/EDGE_CELLS.md,
    /// phase 1b): how requests that arrive at the node's own HTTPS entry (the edge PD, no gateway on
    /// the path) run on `deploy` — the limits of the app's tariff (`mem_bytes`: the guest's memory),
    /// its public variables (never secrets; at most [`EDGE_ENV_MAX`] bytes as postcard) and the
    /// gateway's wall clock now (the node has no clock of its own yet: it counts from this).
    /// `serve: false` switches the app off at the entry (403 `disabled`); a deploy with no policy is
    /// off too, so the gateway decides what the node serves. Sent after every `Deployed` without
    /// an error, again whenever it changes. No answer.
    EdgePolicy {
        deploy: u64,
        serve: bool,
        limits: InvokeLimits,
        realtime_ns: u64,
        /// At most [`MAX_PAIRS`].
        #[serde(deserialize_with = "pairs::deserialize")]
        env: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// gw → system whose `Hello` carries [`CAP_EDGE`]: the certificate request of the node's own
    /// TLS key (docs/EDGE_CELLS.md, certificate). Answer: [`Frame::EdgeCsrReply`].
    EdgeCsr,
    /// system → gw: PKCS#10, DER, for the names the node serves; empty — the edge has not made one
    /// (yet). The key never leaves the node; a new key (a reboot) means a new request.
    EdgeCsrReply { csr: Vec<u8> },
    /// gw → system ([`CAP_EDGE`]): a certificate chain for the node's key, leaf first, DER, at most
    /// [`EDGE_CHAIN_MAX`] bytes in all. Answer at once: [`Frame::EdgeCertTaken`]. The edge checks the
    /// chain after that and serves new connections with it if its leaf carries the node's key; open
    /// connections keep theirs. What came of it: the system's stats `edge_cert_installed`,
    /// `edge_cert_refused`, `edge_cert_leaf` (the first 8 bytes of the SHA-256 of the leaf in use,
    /// big-endian; 0 — none yet).
    EdgeCert {
        /// At most [`MAX_PAIRS`] certificates (a chain is a leaf and a few intermediates): an
        /// unbounded list of byte vectors was 24 bytes of heap for each byte of input, 384 MiB in
        /// the broker's 64 MiB for one frame of empty certificates (GAPS Z1 fuzzing, 10.11).
        #[serde(deserialize_with = "pairs::deserialize")]
        chain: Vec<Vec<u8>>,
    },
    /// system → gw: the chain went to the edge (`None`) or why not.
    EdgeCertTaken { error: Option<Vec<u8>> },
    /// gw → system ([`CAP_EDGE`]): account `tenant` may have `rps` requests a second at the node's
    /// entry (bursts up to twice that) and `calls` more calls from now — set, not added: the
    /// gateway's lease of the account's monthly quota, renewed as it collects [`Frame::EdgeUsage`].
    /// An account without a grant is not served at the entry (429 `limit_exhausted`). `now_ns`:
    /// the gateway's wall clock when it sent this (ns since the Unix epoch; 0 — none): every sync
    /// sends grants, so the node's clock follows the gateway's drift (GAPS D5). No answer.
    EdgeGrant { tenant: u64, rps: u32, calls: u64, now_ns: u64 },
    /// gw → system ([`CAP_EDGE`]): what the entry served. Answer: [`Frame::EdgeUsageReply`].
    EdgeUsage,
    /// system → gw: per deploy, what the entry served since the gateway last asked (the system
    /// hands its counts over and starts again from zero), and the last requests for the apps' logs
    /// (`logs_dropped`: older ones that did not fit). At most [`MAX_PAIRS`] of each.
    EdgeUsageReply {
        #[serde(deserialize_with = "pairs::deserialize")]
        items: Vec<EdgeUse>,
        #[serde(deserialize_with = "pairs::deserialize")]
        logs: Vec<EdgeLog>,
        logs_dropped: u64,
    },
    /// gw → system whose `Hello` carries [`CAP_SEAL`] (docs/SECRETS_NODE.md): the public half of
    /// the node's secrets key (X25519, born in the fetch PD at boot). Answer:
    /// [`Frame::EdgeSealKeyReply`].
    EdgeSealKey,
    /// system → gw: 32 bytes; empty — the fetch PD has not made its key yet (ask again later).
    EdgeSealKeyReply { pk: Vec<u8> },
    /// gw → system ([`CAP_SEAL`]): the deploy's secrets sealed to that key (`spark_seal::seal`),
    /// replacing what the node had for it; empty — none. At most [`EDGE_SEALED_MAX`]. Sent after
    /// its `EdgePolicy` on every session and whenever they change. No answer: what came of it is
    /// in the system's stats (`edge_secrets_taken`, `edge_secrets_refused`).
    EdgeSecrets { deploy: u64, sealed: Vec<u8> },
    /// gw → system whose `Hello` carries [`CAP_TIMERS`] (docs/TIMERS_NODE.md): account `tenant`
    /// is on Free (`free`) or a paid plan — the ceilings of its apps' timers (how many, the gap
    /// between two calls). Sent with every [`Frame::EdgeGrant`]; an account the node has not heard
    /// of is Free. No answer.
    EdgePlan { tenant: u64, free: bool },
    /// gw → system ([`CAP_TIMERS`]): a call of `env.TIMERS` on the gateway's path, or the owner's
    /// `/v1/apps/{name}/timers`, for the app of `deploy` — the node keeps that app's timers.
    /// `path`: `/v1/timers…` as `uno_timers::Book::api` reads it. Answer: [`Frame::TimersApiReply`].
    /// `method`, `path` and `body` together at most [`TIMERS_API_MAX`].
    TimersApi { deploy: u64, free: bool, method: alloc::string::String, path: alloc::string::String, body: Vec<u8> },
    /// system → gw: the answer of [`Frame::TimersApi`] or [`Frame::TimersImport`]: the status and
    /// the JSON body `env.TIMERS` answers with.
    TimersApiReply { status: u16, json: Vec<u8> },
    /// gw → system ([`CAP_TIMERS`]): the app's timers as the VPS kept them (`uno_timers::AppTimers`
    /// JSON), once, when the app moves to the node. The node takes them if it has none for the app
    /// (200) and keeps its own if it has (409); the gateway forgets its copy on either. At most
    /// [`TIMERS_REC_MAX`]. Answer: [`Frame::TimersApiReply`].
    TimersImport { deploy: u64, json: Vec<u8> },
    /// gw → system whose `Hello` carries [`CAP_KV`] (GAPS D1): account `tenant`'s KV at the node's
    /// entry — the plan's limits (`bytes` stored, a value at most `value_max`, `ops_per_call` KV
    /// operations in one request) and the gateway's lease of the plan's monthly KV quota: `reads`
    /// and `writes` more from now (set, not added; renewed with every [`Frame::EdgeGrant`]). An
    /// account the node has no `EdgeKv` for keeps the node's defaults (Free's sizes) and no quota.
    /// No answer.
    EdgeKv { tenant: u64, bytes: u64, value_max: u64, ops_per_call: u32, reads: u64, writes: u64 },
    /// gw → system ([`CAP_KV`]): the KV the entry's requests used. Answer: [`Frame::EdgeKvUsageReply`].
    EdgeKvUsage,
    /// system → gw: per deploy, the KV operations of the entry's requests since the gateway last
    /// asked (handed over, counted from zero again). At most [`MAX_PAIRS`].
    EdgeKvUsageReply {
        #[serde(deserialize_with = "pairs::deserialize")]
        items: Vec<EdgeKvUse>,
    },
    /// Both ways on the data link, only with [`CAP_PARTS`] (docs/KV_LARGE_VALUES.md "step 3", GAPS
    /// D1b): one part of a [`Frame::GuardianReq`] (gw → system) or of a [`Frame::GuardianResp`]
    /// (system → gw) whose encoding is over [`DATA_FRAME_MAX`]. A message that fits is never sent
    /// in parts. The wire id is the request's. `head`: the request's or the answer's head, whole,
    /// on the part at offset 0 only (empty on the others); `data`: bytes `offset..offset + len` of
    /// the **body**, `total` its whole length — the sequence number is the offset, the first part
    /// has 0. The receiver gathers them with `spark_proto::cont::Assembly` under a bound it sets
    /// from the first part, before it keeps a byte (the guardian: the plan's `value_max` + 64 KiB
    /// for `/internal/kv`; the gateway: what it asked for, [`PARTS_HEADER`]). A gap, a repeat or a
    /// changed `total` ends the message; offset 0 starts a new one; `total` 0 gives it up. At most
    /// [`DATA_PART_MAX`] bytes of `data` a part. The broker passes a part to the guardian as it
    /// passes a `GuardianReq` (`K_GUARDIAN_REQ`, payload = this frame).
    GuardianPart { head: Vec<u8>, total: u64, offset: u64, data: Vec<u8> },
    /// gw → system whose `Hello` carries [`CAP_KEEP`] (docs/CONTROL_CHANNEL.md §7): the first frame
    /// of a session whose gateway reconciles instead of starting anew. The system has kept what
    /// it held when the session began — deploys, their cells, the entry's routes, policies,
    /// grants and secrets — and keeps serving it; from here until [`Frame::SyncEnd`] a
    /// [`Frame::DeploySigned`] under the number and with the identity of a deploy it holds
    /// ([`SyncDeploy`]) keeps that deploy as it is. Answer: [`Frame::SyncHeld`]. A session whose
    /// first frame is anything else is a gateway from before this: the system forgets everything
    /// then, as it always did at the start of a session.
    ///
    /// `reports`: the gateway reads what the system says of itself on the stream it opens
    /// (`REPORT`, a session with streams only; only to a system with [`CAP_REPORT`]), and the
    /// system sends its reports there by itself for as long as the session lives
    /// ([`Frame::NodeState`], [`Frame::NodeUsage`], [`Frame::NodeCsr`]). `false`: it says nothing
    /// but its `Hello`, and the gateway asks (`EdgeUsage`, `EdgeCsr`, `EdgeSealKey`), as before —
    /// a system answers those in any session (docs/CONTROL_CHANNEL.md §2.4).
    SyncBegin { reports: bool },
    /// system → gw: the deploys it holds, at most [`SYNC_HELD_MAX`]. The gateway registers its own
    /// under the numbers the system has them by (and numbers new ones above all of these).
    SyncHeld {
        #[serde(deserialize_with = "pairs::held")]
        held: Vec<SyncDeploy>,
    },
    /// gw → system: the gateway has named every deploy it wants. The system removes the deploys
    /// held at [`Frame::SyncBegin`] that were not named since. Answer: [`Frame::SyncDone`]. A
    /// session that ends before this removes nothing.
    SyncEnd,
    /// system → gw: deploys kept as they were, made since [`Frame::SyncBegin`], removed now.
    /// All zero: there was no reconciliation to end.
    SyncDone { kept: u32, added: u32, dropped: u32 },
    /// system → gw, by itself, on the stream the system opens (`REPORT`) — only to a gateway
    /// whose [`Frame::SyncBegin`] said `reports`, and only from a system whose `Hello` carries
    /// [`CAP_REPORT`] (docs/CONTROL_CHANNEL.md §2.2). What the system is: `boot_id` — this boot
    /// of it (another number: it restarted and holds nothing it held before); `config_gen` —
    /// grows with every change of its deploys; `deploys` — how many it holds; `csr_hash` — the
    /// first 8 bytes of the SHA-256 of its certificate request, big-endian (0: none yet);
    /// `seal_pk` — the public half of its secrets key (empty: none yet). Said right after
    /// `SyncBegin`, before anything else of the session, and again when one of them changed.
    NodeState { boot_id: u64, config_gen: u64, deploys: u32, csr_hash: u64, seal_pk: Vec<u8> },
    /// system → gw on `REPORT`: what the entry served since the report before, by account and
    /// app (not by the number of a deploy: the gateway gives the numbers, and another gateway
    /// has others). About every [`report::PERIOD_MS`] while there is something to say, one at a
    /// time: the system keeps it until [`Frame::NodeUsageAck`] names its `seq` and says it again
    /// on the next session, so a report lost with its link is neither lost nor counted twice
    /// (the gateway does not count a `seq` of a `boot_id` it has counted, [`report::Seen`]).
    /// At most [`MAX_PAIRS`] of each list; what does not fit waits for the next report.
    NodeUsage {
        seq: u64,
        #[serde(deserialize_with = "pairs::deserialize")]
        items: Vec<NodeUse>,
        #[serde(deserialize_with = "pairs::deserialize")]
        kv: Vec<NodeKvUse>,
        #[serde(deserialize_with = "pairs::deserialize")]
        logs: Vec<NodeLog>,
        logs_dropped: u64,
    },
    /// gw → system: the [`Frame::NodeUsage`] with this `seq` is counted. No answer.
    NodeUsageAck { seq: u64 },
    /// system → gw on `REPORT`: its certificate request (as [`Frame::EdgeCsrReply`]), when it has
    /// one after `SyncBegin` and when it has a new one. The certificate comes as [`Frame::EdgeCert`].
    NodeCsr { csr: Vec<u8> },
    /// gw → system whose `Hello` carries [`CAP_DEBT`] (docs/CONTROL_CHANNEL.md §9): for how many
    /// seconds without a grant of its gateway the system renews an account's last batch of calls
    /// by itself ([`report::Lease`]); after that the account's requests get 503 until a grant
    /// comes. 0 — never: a batch that is used up is 429 `limit_exhausted` until the gateway
    /// grants again, as it was before this frame. At most [`report::DEBT_MAX_S`] (more is cut to
    /// it). Kept until the next one; a session whose gateway does not reconcile sets it to 0.
    /// No answer.
    NodePolicy { debt_s: u32 },
    /// gw → system whose `Hello` carries [`CAP_USAGE_ASK`] (review 11.11, LOW-8): a gateway that
    /// does not read the node's reports (a session without streams, `SPARK_LINK_REPORTS=0`, a
    /// session that is not reconciled) asks for one instead of asking what the entry served
    /// ([`Frame::EdgeUsage`], whose answer gives the counts up — an answer lost with its link was
    /// calls nobody was billed for). The answer, [`Frame::NodeUsageReply`], is the report that
    /// waits for its acknowledgement, the same again, or — none waiting — a new one of what was
    /// served since; the node keeps it until [`Frame::NodeUsageAck`] names its `seq`, as it keeps
    /// a report it said by itself. The gateway counts a `(boot_id, seq)` once
    /// ([`report::Seen`]). Asked on a session of either kind; then not [`Frame::EdgeKvUsage`]
    /// either (the report holds the KV).
    NodeUsageAsk,
    /// system → gw: the answer of [`Frame::NodeUsageAsk`] — this boot of the system (as in
    /// [`Frame::NodeState`]) and the report (as [`Frame::NodeUsage`]); `seq` 0 with empty lists:
    /// nothing was served since the last one.
    NodeUsageReply {
        boot_id: u64,
        seq: u64,
        #[serde(deserialize_with = "pairs::deserialize")]
        items: Vec<NodeUse>,
        #[serde(deserialize_with = "pairs::deserialize")]
        kv: Vec<NodeKvUse>,
        #[serde(deserialize_with = "pairs::deserialize")]
        logs: Vec<NodeLog>,
        logs_dropped: u64,
    },
    /// gw → system whose `Hello` carries [`CAP_COMING`] (docs/CONTROL_CHANNEL.md §12): the apps
    /// the gateway is bringing back to the node after its reboot. A request at the node's entry
    /// for one of them that has no deploy here yet is answered 503 `unavailable` with
    /// `Retry-After`, not 404 `not_found`; `all`: so is a request for any name without a deploy
    /// (the gateway does not know its list yet). `first`: this begins the list anew (what the
    /// node had is dropped); otherwise `names` are added. An empty `first` without `all`: nothing
    /// is coming. A name with a deploy is served as always, whatever the list says. The node keeps
    /// at most [`COMING_MAX`] names (more are not kept: 404). From its boot until the first of
    /// these the node answers as with `all` — or until the first [`Frame::EdgeGrant`] of a
    /// gateway that has sent none (an older gateway). No answer.
    EdgeComing {
        first: bool,
        all: bool,
        /// At most [`MAX_PAIRS`] names of [`COMING_NAME_MAX`] bytes; a longer list comes in
        /// several frames, the first with `first`.
        #[serde(deserialize_with = "pairs::deserialize")]
        names: Vec<Vec<u8>>,
    },
    /// gw → system ([`CAP_COMING`]): which coming apps were asked for at the entry. Answer:
    /// [`Frame::EdgeComingReply`].
    EdgeComingAsk,
    /// system → gw: the names of the list (or any, under `all`) asked for at the entry since the
    /// gateway last asked (each once, at most [`MAX_PAIRS`]; handed over, counted anew), how many
    /// names the list holds, and how many more deploys the node has room for (its ceiling less
    /// what it holds).
    EdgeComingReply {
        #[serde(deserialize_with = "pairs::deserialize")]
        asked: Vec<Vec<u8>>,
        coming: u32,
        room: u32,
    },
}

/// What the entry served of one app ([`Frame::NodeUsage`]): the account, the app's name, and the
/// counts as in [`Frame::EdgeUsageReply`] (`used.deploy`: the number the system has the deploy
/// under — a hint, the row's key is the account and the name).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeUse {
    pub tenant: u64,
    pub app: Vec<u8>,
    pub used: EdgeUse,
}

/// The KV of one app's requests at the entry ([`Frame::NodeUsage`]), as [`NodeUse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeKvUse {
    pub tenant: u64,
    pub app: Vec<u8>,
    pub used: EdgeKvUse,
}

/// One request the entry served, for its app's log ([`Frame::NodeUsage`]), as [`NodeUse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLog {
    pub tenant: u64,
    pub app: Vec<u8>,
    pub log: EdgeLog,
}

/// One deploy a cell system holds ([`Frame::SyncHeld`]): the gateway's number it was made under
/// and what it is — the account, the app's name, the SHA-256 of its signed manifest (which names
/// the code and the bundle) and the per-cell memory it was given. A [`Frame::DeploySigned`] with
/// all five equal is the same deploy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDeploy {
    pub deploy: u64,
    pub tenant: u64,
    pub app: Vec<u8>,
    pub sig: [u8; 32],
    pub mem_bytes: u64,
}

/// The deploys of one [`Frame::SyncHeld`] at most: what a cell system holds at most (the
/// manager's `MAX_DEPLOYS`). About 80 bytes and the app's name each on the wire.
pub const SYNC_HELD_MAX: usize = 4096;
/// What a cell system puts into one [`Frame::SyncHeld`] at most, counted as
/// [`SYNC_DEPLOY_BYTES`] and the app's name a deploy: the frame fits a short exchange (1 MiB) and
/// the manager's ring whatever the names are. With names of 63 bytes (a DNS label) that is every
/// one of [`SYNC_HELD_MAX`] deploys.
pub const SYNC_HELD_BYTES: usize = 768 << 10;
/// An upper bound of one [`SyncDeploy`] on the wire less its app's name: two numbers and the
/// memory as varints (10 bytes each at most), the hash, the name's length.
pub const SYNC_DEPLOY_BYTES: usize = 3 * 10 + 32 + 5;

/// The KV of one deploy's requests at the node's entry ([`Frame::EdgeKvUsageReply`]): operations as
/// the gateway's meter counts them (a read: get, list, a batch's check, getWithVersion; a write:
/// put, delete, incr, a batch's put or delete), `refused`: operations refused for the plan's KV
/// limits (per request, the month's lease).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeKvUse {
    pub deploy: u64,
    pub reads: u64,
    pub writes: u64,
    pub refused: u64,
}

/// What the node's entry served of one deploy ([`Frame::EdgeUsageReply`]). `calls`: requests that
/// reached customer code (as the gateway counts calls: not `Unavailable`, not refused at the
/// entry); `cpu_us`: guest CPU; `egress_bytes`: response heads and bodies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeUse {
    pub deploy: u64,
    pub calls: u64,
    pub ok: u64,
    pub cpu_limit: u64,
    /// every other end but `Ok` (`wall_limit` among them); `status_5xx`: of `ok`, the app's own 5xx
    pub errors: u64,
    pub wall_limit: u64,
    pub status_5xx: u64,
    pub unavailable: u64,
    pub cpu_us: u64,
    pub wall_us: u64,
    pub egress_bytes: u64,
    /// refused at the entry: requests a second, quota, switched off
    pub rate_limited: u64,
    pub quota: u64,
    pub off: u64,
}

impl EdgeUse {
    /// `other`'s counts are this deploy's from now on: what the entry served of a deploy that was
    /// removed at the end of a reconciliation belongs to the deploy that has its app then
    /// (`crate::sync`). The number stays this one's.
    pub fn absorb(&mut self, other: &EdgeUse) {
        for (a, b) in [
            (&mut self.calls, other.calls),
            (&mut self.ok, other.ok),
            (&mut self.cpu_limit, other.cpu_limit),
            (&mut self.errors, other.errors),
            (&mut self.wall_limit, other.wall_limit),
            (&mut self.status_5xx, other.status_5xx),
            (&mut self.unavailable, other.unavailable),
            (&mut self.cpu_us, other.cpu_us),
            (&mut self.wall_us, other.wall_us),
            (&mut self.egress_bytes, other.egress_bytes),
            (&mut self.rate_limited, other.rate_limited),
            (&mut self.quota, other.quota),
            (&mut self.off, other.off),
        ] {
            *a = a.saturating_add(b);
        }
    }
}

impl EdgeKvUse {
    /// As [`EdgeUse::absorb`].
    pub fn absorb(&mut self, other: &EdgeKvUse) {
        self.reads = self.reads.saturating_add(other.reads);
        self.writes = self.writes.saturating_add(other.writes);
        self.refused = self.refused.saturating_add(other.refused);
    }
}

/// One request the node's entry served, for its app's log ([`Frame::EdgeUsageReply`]): what the
/// gateway writes for a call of its own (method, path, status, time, CPU, what the app printed,
/// the trap). `at_ns`: when it came, by the gateway's clock as the node keeps it (`EdgePolicy`);
/// `status`: the app's, for `Outcome::Ok` (else the gateway's platform error for `outcome`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeLog {
    pub deploy: u64,
    pub at_ns: u64,
    pub method: alloc::string::String,
    pub path: alloc::string::String,
    pub outcome: Outcome,
    pub status: u16,
    pub wall_us: u64,
    pub cpu_us: u64,
    /// (level, text); at most [`EDGE_LOG_LINES`], each cut to [`EDGE_LOG_LINE_MAX`] bytes.
    #[serde(deserialize_with = "pairs::log_lines")]
    pub lines: Vec<(u8, alloc::string::String)>,
    pub trap: Option<alloc::string::String>,
}

/// What one [`EdgeLog`] keeps of the app's output.
pub const EDGE_LOG_LINES: usize = 32;
pub const EDGE_LOG_LINE_MAX: usize = 2000;

/// In a system's `Hello` label: requests reach its cells from its own HTTPS entry too (the edge
/// PD); it takes [`Frame::EdgePolicy`].
pub const CAP_EDGE: &str = "caps=edge";
/// In a system's `Hello` label: its fetch PD holds the apps' secrets (docs/SECRETS_NODE.md); it
/// answers [`Frame::EdgeSealKey`] and takes [`Frame::EdgeSecrets`].
pub const CAP_SEAL: &str = "caps=seal";
/// A [`Frame::EdgeSecrets`] `sealed` at most (`spark_seal::SEALED_MAX`).
pub const EDGE_SEALED_MAX: usize = 256 << 10;
/// In a system's `Hello` label: it keeps and fires its apps' timers (`env.TIMERS`) itself, in its
/// guardian's journal by its own clock (docs/TIMERS_NODE.md); it takes [`Frame::EdgePlan`],
/// [`Frame::TimersApi`] and [`Frame::TimersImport`].
pub const CAP_TIMERS: &str = "caps=timers";
/// In a system's `Hello` label, with [`CAP_TIMERS`]: it keeps the timers of apps not deployed there
/// too and answers the gateway's ask which to load before their timers come (`Frame::TimersApi` of
/// deploy 0 on `uno_timers::due::PATH`, docs/TIMERS_NODE.md). Without it a gateway keeps loaded
/// the apps with timers it knows of (an older node drops the timers of an app it no longer has).
pub const CAP_TIMERS_DUE: &str = "caps=timers-due";
/// The path of that ask (`uno_timers::due::PATH`).
pub const TIMERS_DUE_PATH: &str = "/v1/node/due";
/// In a system's `Hello` label: its apps' KV at the entry is the node's own (GAPS D1); it takes
/// [`Frame::EdgeKv`] and answers [`Frame::EdgeKvUsage`].
pub const CAP_KV: &str = "caps=kv";
/// A [`Frame::TimersApi`]'s method, path and body together at most.
pub const TIMERS_API_MAX: usize = 64 << 10;
/// One app's timers as the node stores them (`uno_timers::AppTimers` JSON) at most: one value of
/// the guardian's KV with room to spare (`uno_guardian_link::kv::VALUE_MAX`, 1 MiB).
pub const TIMERS_REC_MAX: usize = 256 << 10;
/// A [`Frame::EdgeCert`] chain at most, all certificates together (Let's Encrypt's are ~4 KiB).
pub const EDGE_CHAIN_MAX: usize = 32 << 10;
/// The public variables of one [`Frame::EdgePolicy`], postcard-encoded, at most: they travel in
/// the room a cell's message keeps for them (`spark_bmsg::EDGE_IN_MAX`).
pub const EDGE_ENV_MAX: usize = 32 << 10;

/// In a system's `Hello` label: a new session does not make it forget what it holds
/// (docs/CONTROL_CHANNEL.md §7); it answers [`Frame::SyncBegin`] and [`Frame::SyncEnd`].
pub const CAP_KEEP: &str = "caps=keep";

/// In a system's `Hello` label: it says what it is and what its entry served by itself, to a
/// gateway that asks for it in [`Frame::SyncBegin`] (docs/CONTROL_CHANNEL.md §2.2):
/// [`Frame::NodeState`], [`Frame::NodeUsage`], [`Frame::NodeCsr`]; it takes [`Frame::NodeUsageAck`].
pub const CAP_REPORT: &str = "caps=report";
/// In a system's `Hello` label: it takes [`Frame::NodePolicy`] (docs/CONTROL_CHANNEL.md §9).
pub const CAP_DEBT: &str = "caps=debt";
/// In a system's `Hello` label: it answers [`Frame::NodeUsageAsk`] (review 11.11, LOW-8).
pub const CAP_USAGE_ASK: &str = "caps=usage-ask";
/// In a system's `Hello` label: it takes [`Frame::EdgeComing`] and answers
/// [`Frame::EdgeComingAsk`] — its entry answers 503 with `Retry-After` for an app the gateway is
/// bringing back after the node's reboot, not 404 (docs/CONTROL_CHANNEL.md §12).
pub const CAP_COMING: &str = "caps=coming";
/// The names of the coming apps a node keeps at most ([`Frame::EdgeComing`]): twice its deploys.
pub const COMING_MAX: usize = 8192;
/// A name in [`Frame::EdgeComing`] at most (an app's name; `spark_bmsg::APP_NAME_MAX`).
pub const COMING_NAME_MAX: usize = 63;

/// Does a system's `Hello` label carry the word `cap` (`CAP_*`)? A label is words between
/// spaces, with the punctuation of a sentence around some of them (`…; caps=offer caps=edge)`):
/// the word is looked for whole, so `caps=timers` is not found in `caps=timers-due`.
pub fn has_cap(label: &str, cap: &str) -> bool {
    !cap.is_empty() && label.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '(' | ')')).any(|w| w == cap)
}

/// Word in a system's `Hello` label: it answers [`Frame::ArtifactOffer`].
pub const CAP_OFFER: &str = "caps=offer";
/// In a system's `Hello` label: a guardian PD is on board, [`Frame::GuardianReq`] is answered.
pub const CAP_GUARDIAN: &str = "caps=guardian";
/// In a system's `Hello` label: the data service's node copies to its keeper through
/// [`Frame::Repl`] frames.
pub const CAP_REPL: &str = "caps=repl";
/// In a system's `Hello` label: its guardian takes a request in [`Frame::GuardianPart`]s and
/// answers in parts when the request's [`PARTS_HEADER`] lets it. Without it (an old node) the
/// gateway keeps to one message a request and refuses a larger one `TOO_LARGE`, as before.
pub const CAP_PARTS: &str = "caps=parts";
/// A request header on the data link: the gateway takes the answer's body in
/// [`Frame::GuardianPart`]s up to this many bytes (decimal). Without it (an old gateway) the
/// guardian keeps to one message an answer.
pub const PARTS_HEADER: &str = "x-uno-parts";
/// The body bytes of one [`Frame::GuardianPart`] at most (the data link's working size: a big
/// message holds the copy's ACKs behind it on the broker ↔ guardian ring).
pub const DATA_PART_MAX: usize = DATA_SEGMENT_MAX;
/// An encoded [`Frame::GuardianReq`], [`Frame::GuardianResp`] or [`Frame::Repl`] is at most this:
/// one message of the broker ↔ guardian ring on seL4 (`spark_bmsg::DATA_MSG_MAX`, the same number;
/// the ring holds 2 MiB and a message must fit it whole, or the bridge is broken for good). The
/// gateway refuses a larger request before sending it (`TOO_LARGE`); the guardian answers with a
/// refusal instead of a larger page.
pub const DATA_FRAME_MAX: usize = (1 << 20) - 64;
/// The working size of one `Repl` segment or of a `GuardianResp` body (the engine's advice,
/// docs/DATA_LINK.md §5): the ring is a FIFO drained in 4 KiB pieces, so a big message holds the
/// copy's ACKs behind it for milliseconds, not seconds.
pub const DATA_SEGMENT_MAX: usize = 256 << 10;

/// Length of a signed manifest (`spark_manifest::ENVELOPE_LEN`; every executor asserts the two
/// equal at compile time).
pub const SIGNED_LEN: usize = 312;
/// Longest app name a manifest holds.
pub const APP_NAME_MAX: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Short,
    TooBig,
    Version(u16),
    Malformed,
}

/// Header: `u32 len (of everything after this field) | u16 version | u64 invocation_id`, little endian.
pub const HDR: usize = 4 + 2 + 8;

/// Total size of the frame whose first 4 bytes are `len` (for readers that gather a frame from a
/// byte stream before decoding it), or why it can never be a frame.
pub fn frame_len(len: [u8; 4]) -> Result<usize, DecodeError> {
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(DecodeError::TooBig);
    }
    if len < 10 {
        return Err(DecodeError::Malformed);
    }
    Ok(4 + len)
}

pub fn encode(invocation_id: u64, frame: &Frame) -> Vec<u8> {
    let payload = postcard::to_allocvec(frame).expect("postcard encode into Vec cannot fail");
    let mut out = Vec::with_capacity(HDR + payload.len());
    out.extend_from_slice(&((2 + 8 + payload.len()) as u32).to_le_bytes());
    out.extend_from_slice(&PROTO_VERSION.to_le_bytes());
    out.extend_from_slice(&invocation_id.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Decode one frame from the start of `buf`. Returns the frame and the number of bytes used,
/// or `Short` if more bytes are needed. Never panics on hostile input.
pub fn decode(buf: &[u8]) -> Result<(u64, Frame, usize), DecodeError> {
    if buf.len() < 4 {
        return Err(DecodeError::Short);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME {
        return Err(DecodeError::TooBig);
    }
    if len < 10 {
        return Err(DecodeError::Malformed);
    }
    if buf.len() < 4 + len {
        return Err(DecodeError::Short);
    }
    let ver = u16::from_le_bytes([buf[4], buf[5]]);
    if ver != PROTO_VERSION {
        return Err(DecodeError::Version(ver));
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&buf[6..14]);
    let frame: Frame = postcard::from_bytes(&buf[14..4 + len]).map_err(|_| DecodeError::Malformed)?;
    Ok((u64::from_le_bytes(id), frame, 4 + len))
}

/// The manager ↔ cell mailbox inside a seL4 cell system (docs/S1D_E2E.md §3). A cell has no
/// network and no secrets: its only channel is one shared page plus a notification. The trusted
/// side (manager/broker) writes a [`CellIn`] and signals; the cell runs and writes a [`CellOut`]
/// and signals back. Both are the same `no_std` postcard types the gateway protocol already uses,
/// so a host call crosses cell → manager → gateway unchanged. Identity (`invocation_id`) is never
/// in these messages: the manager stamps it, the cell cannot.
pub mod cell {
    use super::{ErrCode, HostCall, HostReply, HostResult, Outcome, ReqHead, Usage};
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Serialize};

    /// Trusted side → cell.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum CellIn {
        /// Run one invocation. The code and bundle are already mapped read-only in the cell; this
        /// carries only what the gateway supplies per request.
        Invoke {
            limits: super::InvokeLimits,
            seed: [u8; 32],
            realtime_ns: u64,
            /// At most [`super::MAX_PAIRS`].
            #[serde(deserialize_with = "super::pairs::deserialize")]
            env: Vec<(Vec<u8>, Vec<u8>)>,
            head: Vec<u8>,
            body: Vec<u8>,
        },
        /// Answer to the cell's last [`CellOut::HostCall`].
        Result { result: HostResult },
        /// Acknowledge a [`CellOut::Log`]; keep running.
        Continue,
        /// One part of a `CellIn` larger than the mailbox ([`super::cont`]): `data` at `offset` of
        /// the `total` bytes of its encoding. The cell keeps it and answers [`CellOut::More`];
        /// the last part completes the message, which is then acted on as if it had come whole.
        /// `total` 0: the message is given up, the cell frees what it gathered (and answers
        /// [`CellOut::More`]).
        Part { total: u32, offset: u32, data: Vec<u8> },
        /// The cell's last [`CellOut::Part`] is taken: the next one, please.
        More,
        /// The answer to a fetch whose body is larger than the node passes whole (GAPS S4,
        /// docs/FETCH_NODE.md "Large bodies"): `reply` as [`CellIn::Result`] would carry it, with
        /// the body's first bytes; `len` its whole length when the site said it (0: not known).
        /// The rest follows as [`CellIn::Piece`]s, each when the cell asks with [`CellOut::More`];
        /// a cell that says anything else gives the answer up. The cell gathers the body in its own
        /// heap ([`crate::mbox::cell_call`]), at most [`FETCH_BIG_MAX`].
        Opened { reply: HostReply, len: u64 },
        /// The next bytes of an [`CellIn::Opened`] answer's body; `end` 0: more to come, 1: the last,
        /// below 0: it broke off with that `ErrCode::code` (the guest gets the error, not a part).
        Piece { data: Vec<u8>, end: i32 },
        /// The fetch's request body, which the cell sends in parts, is wanted again from its first
        /// part (the node has counted the call's secrets in it: their values' lengths go first).
        Again,
    }

    /// A cell's fetch body either way at most: the gateway's plans go up to 16 MiB (`body_max`;
    /// `spark_bmsg::FETCH_BIG_BODY_MAX`).
    pub const FETCH_BIG_MAX: usize = 16 << 20;

    /// The encoding of `CellIn::Piece { data, end }` without building the variant.
    pub fn piece_in(data: &[u8], end: i32) -> Vec<u8> {
        let mut v = Vec::with_capacity(data.len() + 16);
        v.push(6); // variant 6, `Piece` (a test holds it)
        postcard::to_extend(&(data, end), v).expect("postcard encode into Vec cannot fail")
    }

    /// `CellIn::Again` encoded.
    pub const AGAIN: [u8; 1] = [7];

    /// Which fetch-class host call a message in parts is, and its head.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FetchHead {
        /// `Fetch` of a core module (ABI v1): its JSON head
        V1(Vec<u8>),
        /// `HttpFetch` of a component
        Http(ReqHead),
        /// `FetchStart`
        Start(ReqHead),
    }

    /// The start of an encoded [`CellOut::HostCall`] of a fetch, read from the first part of it:
    /// everything before the request's body (GAPS S4). Whoever passes a large body on as it
    /// arrives (the manager) takes `body_len` bytes from `body_at`; the few bytes after them are
    /// the call's timeout ([`fetch_call_tail`]).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FetchCall {
        pub call_id: u32,
        pub head: FetchHead,
        pub body_len: usize,
        pub body_at: usize,
    }

    /// The bytes of an encoded fetch call after its body at most: an `Option<u64>` (the timeout).
    pub const FETCH_TAIL_MAX: usize = 11;

    /// [`FetchCall`] of the message that starts with `first`; `None` if that is not a fetch-class
    /// host call (`Fetch`, `HttpFetch`, `FetchStart`) whose head lies wholly in `first`.
    pub fn fetch_call(first: &[u8]) -> Option<FetchCall> {
        let (&tag, rest) = first.split_first()?;
        if tag != 0 {
            return None; // variant 0, `HostCall`
        }
        let (call_id, rest) = postcard::take_from_bytes::<u32>(rest).ok()?;
        let (variant, rest) = postcard::take_from_bytes::<u32>(rest).ok()?;
        let (head, rest) = match variant {
            13 => postcard::take_from_bytes::<Vec<u8>>(rest).ok().map(|(h, r)| (FetchHead::V1(h), r))?,
            17 => postcard::take_from_bytes::<ReqHead>(rest).ok().map(|(h, r)| (FetchHead::Http(h), r))?,
            19 => postcard::take_from_bytes::<ReqHead>(rest).ok().map(|(h, r)| (FetchHead::Start(h), r))?,
            _ => return None,
        };
        let (body_len, rest) = postcard::take_from_bytes::<u64>(rest).ok()?;
        Some(FetchCall { call_id, head, body_len: usize::try_from(body_len).ok()?, body_at: first.len() - rest.len() })
    }

    /// The bytes after a fetch call's body: its timeout (`Fetch` has none). `None`: not what such a
    /// call ends with.
    pub fn fetch_call_tail(head: &FetchHead, tail: &[u8]) -> Option<Option<u64>> {
        match head {
            FetchHead::V1(_) => tail.is_empty().then_some(None),
            _ => match postcard::take_from_bytes::<Option<u64>>(tail) {
                Ok((t, [])) => Some(t),
                _ => None,
            },
        }
    }

    /// The answer of an [`CellIn::Opened`] with its whole body in place.
    pub fn opened_with(reply: HostReply, body: Vec<u8>) -> HostResult {
        Ok(match reply {
            HostReply::Http { head, .. } => HostReply::Http { head, body },
            HostReply::HttpResp { head, .. } => HostReply::HttpResp { head, body },
            HostReply::FetchDone { id, result: Ok((head, _)) } => HostReply::FetchDone { id, result: Ok((head, body)) },
            HostReply::FetchDone { id, result: Err(e) } => HostReply::FetchDone { id, result: Err(e) },
            _ => HostReply::Bytes(body),
        })
    }

    /// The answer of an [`CellIn::Opened`] whose body broke off: the error where its reply would
    /// carry it (`FetchWait`'s in the request's own result).
    pub fn opened_err(reply: &HostReply, code: ErrCode) -> HostResult {
        match reply {
            HostReply::FetchDone { id, .. } => Ok(HostReply::FetchDone { id: *id, result: Err(code) }),
            _ => Err(code),
        }
    }

    /// The first bytes of an [`CellIn::Opened`] reply's body, taken out of it.
    pub fn opened_take(reply: &mut HostReply) -> Vec<u8> {
        match reply {
            HostReply::Http { body, .. } | HostReply::HttpResp { body, .. } | HostReply::Bytes(body) | HostReply::FetchDone { result: Ok((_, body)), .. } => core::mem::take(body),
            _ => Vec::new(),
        }
    }

    /// The largest `data` of a [`CellOut::Part`] the cell sends: with a ring message's header it
    /// is still one part of a ring (`spark_bmsg::PART_MAX`), so the manager passes a response on
    /// to the entry part by part without keeping any.
    pub const PART_OUT: usize = 192 << 10;
    /// The largest `data` of a [`CellIn::Part`]: what the mailbox holds (1 MiB less its control
    /// block) with room for the part's own framing.
    pub const PART_IN_MAX: usize = (1 << 20) - 64 - 32;
    /// The largest `CellIn` a cell gathers from parts: a request body of 10 MiB with its heads and
    /// environment. The buffer is the cell's own memory, inside its deploy's quota.
    pub const IN_MAX: usize = (10 << 20) + (512 << 10);

    /// The encoding of `CellOut::Part { total, offset, data }` without building the variant (no
    /// second copy of `data`).
    pub fn part_out(total: u32, offset: u32, data: &[u8]) -> Vec<u8> {
        part(total, offset, data)
    }

    /// The encoding of `CellIn::Part { total, offset, data }`, as [`part_out`].
    pub fn part_in(total: u32, offset: u32, data: &[u8]) -> Vec<u8> {
        part(total, offset, data)
    }

    /// `Part` is variant 3 of both enums (a test holds it).
    fn part(total: u32, offset: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(data.len() + 16);
        v.push(3);
        postcard::to_extend(&(total, offset, data), v).expect("postcard encode into Vec cannot fail")
    }

    /// The start of an encoded [`CellIn::Invoke`], up to and including the length of its body:
    /// followed by `body_len` bytes of body it is the whole message. For whoever passes a large
    /// body on to a cell as it arrives, without holding it (the manager, GAPS S3b).
    pub fn invoke_prefix(limits: &super::InvokeLimits, seed: &[u8; 32], realtime_ns: u64, env: &[(Vec<u8>, Vec<u8>)], head: &[u8], body_len: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 + head.len() + env.iter().map(|(k, v)| k.len() + v.len() + 8).sum::<usize>());
        v.push(0); // variant 0, `Invoke`
        postcard::to_extend(&(limits, seed, realtime_ns, env, head, body_len as u64), v).expect("postcard encode into Vec cannot fail")
    }

    /// The start of an encoded [`CellOut::Done`] that carries a response, read from the first
    /// part of it: everything before the body.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DoneHead {
        pub outcome: Outcome,
        pub usage: Usage,
        /// The response's head.
        pub head: Vec<u8>,
        /// Bytes of the response's body.
        pub body_len: usize,
        /// Where the body starts in the encoded message.
        pub body_at: usize,
    }

    /// [`DoneHead`] of the message that starts with `first`; `None` if that is not a `Done` with
    /// a response whose head lies wholly in `first`. Whoever passes a large response on as it
    /// arrives (the manager, GAPS S3b) takes `body_len` bytes from `body_at` and drops the rest
    /// (the error text and the cell's own figures, which mean nothing next to a response).
    pub fn done_head(first: &[u8]) -> Option<DoneHead> {
        let (&tag, rest) = first.split_first()?;
        if tag != 2 {
            return None; // variant 2, `Done`
        }
        let ((outcome, usage, response), after) = postcard::take_from_bytes::<(Outcome, Usage, Option<(Vec<u8>, u64)>)>(rest).ok()?;
        let (head, body_len) = response?;
        Some(DoneHead { outcome, usage, head, body_len: usize::try_from(body_len).ok()?, body_at: first.len() - after.len() })
    }

    /// Bytes of the encoded [`CellOut::Done`] that follow a response's body, at most: the error
    /// text (none next to a response; the cell cuts it) and two numbers.
    pub const DONE_TAIL_MAX: usize = 64 << 10;

    /// Cell → trusted side.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub enum CellOut {
        /// The guest called a host function; `call_id` is the cell's own counter.
        HostCall { call_id: u32, call: HostCall },
        /// A guest log line (already truncated to the per-invocation budget by the runtime).
        Log { level: u8, text: Vec<u8> },
        /// The invocation ended. `response` is present only on `Ok`.
        Done {
            outcome: Outcome,
            usage: Usage,
            response: Option<(Vec<u8>, Vec<u8>)>,
            error: Option<String>,
            runtime_init_us: u64,
            /// High-water mark of the cell's heap (bytes it actually touched).
            heap_bytes: u64,
        },
        /// One part of a `CellOut` larger than the mailbox ([`super::cont`]): `data` at `offset`
        /// of the `total` bytes of its encoding. The trusted side answers [`CellIn::More`] and the
        /// cell sends the next; any other answer ends the message there (a refusal: for a host
        /// call it is the call's result).
        Part { total: u32, offset: u32, data: Vec<u8> },
        /// The last [`CellIn::Part`] is kept: the next one, please.
        More,
    }
}

/// Blocking frame transport over any byte stream (gateway ↔ cell system over TCP). `std` only;
/// the cell side in seL4 frames over shared memory, not this.
#[cfg(feature = "std")]
pub mod io {
    use super::{Frame, decode, encode, frame_len};
    extern crate std;
    use std::io::{self, Read, Write};
    use std::vec::Vec;

    /// Read exactly one frame, blocking. `UnexpectedEof` at a frame boundary means the peer closed.
    pub fn read_frame<R: Read>(r: &mut R) -> io::Result<(u64, Frame)> {
        let mut len = [0u8; 4];
        r.read_exact(&mut len)?;
        let total = frame_len(len).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, std::format!("{e:?}")))?;
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&len);
        buf.resize(total, 0);
        r.read_exact(&mut buf[4..])?;
        match decode(&buf) {
            Ok((id, f, _)) => Ok((id, f)),
            Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, std::format!("{e:?}"))),
        }
    }

    pub fn write_frame<W: Write>(w: &mut W, id: u64, f: &Frame) -> io::Result<()> {
        w.write_all(&encode(id, f))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;

    #[test]
    fn a_cap_is_a_whole_word_of_the_label() {
        let node = "uno-spark cell system (seL4, x86_64 with our patched kernel); artifact signing: production keys; caps=offer caps=keep caps=edge caps=timers-due";
        assert!(has_cap(node, CAP_OFFER) && has_cap(node, CAP_KEEP) && has_cap(node, CAP_EDGE) && has_cap(node, CAP_TIMERS_DUE));
        // `caps=timers` is a part of `caps=timers-due`, and not said here
        assert!(node.contains(CAP_TIMERS) && !has_cap(node, CAP_TIMERS));
        assert!(!has_cap(node, CAP_SEAL) && !has_cap(node, "caps=") && !has_cap(node, ""));
        // the model's label closes a bracket after its last word
        let model = "spark-cell-sim (native model, 64-bit host; artifact signing: TEST key; caps=offer caps=keep)";
        assert!(has_cap(model, CAP_OFFER) && has_cap(model, CAP_KEEP) && !has_cap(model, CAP_EDGE));
        // a node that reports and takes the policy of §9 says so in two more words
        assert!(!has_cap(node, CAP_REPORT) && !has_cap(node, CAP_DEBT) && has_cap("…; caps=offer caps=keep caps=report caps=debt caps=edge", CAP_REPORT));
        assert!(has_cap("caps=kv", CAP_KV) && has_cap("x\tcaps=kv\n", CAP_KV) && !has_cap("xcaps=kv", CAP_KV) && !has_cap("caps=kvx", CAP_KV));
    }

    #[test]
    fn roundtrip_all_frames() {
        let frames = vec![
            Frame::HostCall {
                call_id: 7,
                call: HostCall::KvPut { ns: b"default".to_vec(), key: b"k".to_vec(), value: b"v".to_vec(), opts: b"{}".to_vec() },
            },
            Frame::HostCallResult { call_id: 7, result: Ok(HostReply::Int(3)) },
            Frame::HostCallResult { call_id: 8, result: Err(ErrCode::Conflict) },
            Frame::HostCall {
                call_id: 9,
                call: HostCall::HttpFetch {
                    head: ReqHead { method: "POST".into(), url: "https://a.example/x?y=1".into(), headers: vec![("a".into(), "b".into())] },
                    body: b"payload".to_vec(),
                    timeout_ms: Some(1500),
                },
            },
            Frame::HostCallResult {
                call_id: 9,
                result: Ok(HostReply::HttpResp { head: RespHead { status: 201, headers: vec![] }, body: b"ok".to_vec() }),
            },
            Frame::Done { outcome: Outcome::CpuLimit, usage: Usage { cpu_us: 10_001, cell_cpu_us: 12_000, ..Default::default() } },
            Frame::HostCall { call_id: 10, call: HostCall::Sleep { us: 20_000 } },
            Frame::Artifact { hash: [3; 32], len: 5, kind: ArtifactKind::Component, sig: vec![] },
            Frame::ArtifactChunk { hash: [3; 32], offset: 0, data: b"abcde".to_vec() },
            Frame::ArtifactStored { hash: [3; 32], error: Some(b"hash mismatch".to_vec()) },
            Frame::ArtifactOffer { hash: [5; 32], len: 7, kind: ArtifactKind::Component, sig: vec![0x5a; SIGNED_LEN] },
            Frame::ArtifactWanted { hash: [6; 32] },
            Frame::Deploy {
                deploy: 7,
                tenant: 42,
                code: [3; 32],
                bundle: None,
                mem_bytes: 160 << 20,
                max_cells: 10,
                warm_max: 2,
                idle_ms: 60_000,
            },
            Frame::Trace(Trace { cell: 3, cold: true, dispatch_us: 1, acquire_us: 2, in_cell_us: 3, hostcalls: 4, hostcall_broker_us: 5, cell_mem_bytes: 6 }),
            Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() },
            Frame::StatsReply { items: vec![(b"cells_live".to_vec(), 3)] },
            Frame::EdgeGrant { tenant: 42, rps: 5, calls: 1000, now_ns: 1_800_000_000_000_000_000 },
            Frame::EdgeUsage,
            Frame::EdgeUsageReply {
                items: vec![EdgeUse { deploy: 3, calls: 9, ok: 8, errors: 1, cpu_us: 700, rate_limited: 2, ..Default::default() }],
                logs: vec![EdgeLog {
                    deploy: 3,
                    at_ns: 1_800_000_000_000_000_000,
                    method: "POST".into(),
                    path: "/x?y=1".into(),
                    outcome: Outcome::Trap,
                    status: 0,
                    wall_us: 1200,
                    cpu_us: 700,
                    lines: vec![(1, "hello".into()), (3, "boom".into())],
                    trap: Some("unreachable".into()),
                }],
                logs_dropped: 4,
            },
            Frame::Artifact { hash: [4; 32], len: 9, kind: ArtifactKind::Bundle, sig: vec![0xa5; SIGNED_LEN] },
            Frame::DeploySigned { deploy: 8, tenant: 42, app: b"shop-bot".to_vec(), signed: vec![0x5a; SIGNED_LEN], mem_bytes: 160 << 20, max_cells: 10, warm_max: 2, idle_ms: 60_000 },
            Frame::GuardianReq { head: br#"{"method":"POST","path":"/internal/space/bank:main/op","query":"","headers":[["x-uno-account","7"]]}"#.to_vec(), body: b"{}".to_vec() },
            Frame::GuardianResp { head: br#"{"status":200,"headers":[["content-type","application/json"]]}"#.to_vec(), body: b"{\"ok\":true}".to_vec() },
            Frame::Repl { conn: 3, data: vec![0xab; 300] },
            Frame::Repl { conn: 3, data: vec![] },
            Frame::Evict { deploy: 8 },
            Frame::EdgeSealKey,
            Frame::EdgeSealKeyReply { pk: vec![9; 32] },
            Frame::EdgeSecrets { deploy: 8, sealed: vec![0x77; 80] },
            Frame::EdgeSecrets { deploy: 8, sealed: vec![] },
            Frame::EdgePlan { tenant: 42, free: true },
            Frame::TimersApi { deploy: 8, free: false, method: "POST".into(), path: "/v1/timers".into(), body: br#"{"in_s":60}"#.to_vec() },
            Frame::TimersApiReply { status: 201, json: br#"{"id":"t1"}"#.to_vec() },
            Frame::TimersImport { deploy: 8, json: br#"{"account":42,"timers":[]}"#.to_vec() },
            Frame::EdgeKv { tenant: 42, bytes: 1 << 30, value_max: 1 << 20, ops_per_call: 10_000, reads: 5000, writes: 700 },
            Frame::EdgeKvUsage,
            Frame::EdgeKvUsageReply { items: vec![EdgeKvUse { deploy: 3, reads: 9, writes: 4, refused: 1 }] },
            Frame::GuardianPart { head: br#"{"method":"PUT"}"#.to_vec(), total: 1 << 20, offset: 0, data: vec![5; 64] },
            Frame::GuardianPart { head: vec![], total: 1 << 20, offset: 64, data: vec![6; 64] },
            Frame::SyncBegin { reports: false },
            Frame::SyncBegin { reports: true },
            Frame::SyncHeld { held: vec![SyncDeploy { deploy: 8, tenant: 42, app: b"shop-bot".to_vec(), sig: [7; 32], mem_bytes: 160 << 20 }] },
            Frame::SyncHeld { held: vec![] },
            Frame::SyncEnd,
            Frame::SyncDone { kept: 3, added: 1, dropped: 2 },
            Frame::NodeState { boot_id: 0x1122_3344_5566_7788, config_gen: 12, deploys: 3, csr_hash: 0xfeed_face_0000_0001, seal_pk: vec![9; 32] },
            Frame::NodeUsageAsk,
            Frame::NodeUsageReply { boot_id: 55, seq: 0, items: vec![], kv: vec![], logs: vec![], logs_dropped: 0 },
            Frame::NodeUsageReply {
                boot_id: 0x1122_3344_5566_7788,
                seq: 9,
                items: vec![NodeUse { tenant: 42, app: b"shop".to_vec(), used: EdgeUse { deploy: 3, calls: 9, ok: 9, ..Default::default() } }],
                kv: vec![NodeKvUse { tenant: 42, app: b"shop".to_vec(), used: EdgeKvUse { deploy: 3, reads: 2, writes: 1, refused: 0 } }],
                logs: vec![],
                logs_dropped: 1,
            },
            Frame::NodeState { boot_id: 1, config_gen: 0, deploys: 0, csr_hash: 0, seal_pk: vec![] },
            Frame::NodeUsage {
                seq: 7,
                items: vec![NodeUse { tenant: 42, app: b"shop-bot".to_vec(), used: EdgeUse { deploy: 8, calls: 5, ok: 4, errors: 1, cpu_us: 900, wall_us: 4000, egress_bytes: 1 << 20, quota: 2, ..Default::default() } }],
                kv: vec![NodeKvUse { tenant: 42, app: b"shop-bot".to_vec(), used: EdgeKvUse { deploy: 8, reads: 9, writes: 4, refused: 1 } }],
                logs: vec![NodeLog {
                    tenant: 42,
                    app: b"shop-bot".to_vec(),
                    log: EdgeLog { deploy: 8, at_ns: 1_800_000_000_000_000_000, method: "GET".into(), path: "/".into(), outcome: Outcome::Ok, status: 200, wall_us: 800, cpu_us: 300, lines: vec![(1, "hi".into())], trap: None },
                }],
                logs_dropped: 3,
            },
            Frame::NodeUsage { seq: 1, items: vec![], kv: vec![], logs: vec![], logs_dropped: 0 },
            Frame::NodeUsageAck { seq: 7 },
            Frame::NodeCsr { csr: vec![0x30, 0x82, 1, 2] },
            Frame::NodePolicy { debt_s: 1800 },
            Frame::NodePolicy { debt_s: 0 },
            Frame::EdgeComing { first: true, all: true, names: vec![] },
            Frame::EdgeComing { first: false, all: false, names: vec![b"shop".to_vec(), b"blog".to_vec()] },
            Frame::EdgeComingAsk,
            Frame::EdgeComingReply { asked: vec![b"shop".to_vec()], coming: 2, room: 4094 },
            Frame::Invoke {
                deploy: 7,
                limits: InvokeLimits { cpu_us: 10_000, wall_us: 30_000_000, mem_bytes: 128 << 20 },
                seed: [2; 32],
                realtime_ns: 1_893_456_000_000_000_000,
                env: vec![(b"GREETING".to_vec(), b"hi".to_vec())],
                head: b"{}".to_vec(),
                body: vec![],
            },
        ];
        let mut stream = Vec::new();
        for (i, f) in frames.iter().enumerate() {
            stream.extend_from_slice(&encode(i as u64, f));
        }
        let mut off = 0;
        for (i, f) in frames.iter().enumerate() {
            let (id, got, used) = decode(&stream[off..]).unwrap();
            assert_eq!(id, i as u64);
            assert_eq!(&got, f);
            off += used;
        }
        assert_eq!(off, stream.len());
    }

    /// Signing extended the protocol without moving anything: the frames of the unsigned S1-D
    /// protocol keep their bytes (so both sides of a mixed pair decode each other and the refusal
    /// reaches the gateway as text), and the one new frame has the next free number.
    #[test]
    fn signing_keeps_the_old_frames_bytes() {
        let old = encode(0, &Frame::Artifact { hash: [3; 32], len: 5, kind: ArtifactKind::Component, sig: vec![] });
        let mut want = alloc::vec![8u8]; // variant index of Artifact, as before
        want.extend_from_slice(&[3; 32]);
        want.extend_from_slice(&[5, 1, 0]); // len, kind, empty sig
        assert_eq!(&old[14..], &want[..]);
        let stats = encode(0, &Frame::StatsReply { items: vec![] });
        let signed = encode(0, &Frame::DeploySigned { deploy: 0, tenant: 0, app: vec![], signed: vec![], mem_bytes: 0, max_cells: 0, warm_max: 0, idle_ms: 0 });
        assert_eq!(signed[14], stats[14] + 1);
        // ... and so did eviction: `Evict` is the next number after `DeploySigned`, nothing moved
        let evict = encode(0, &Frame::Evict { deploy: 5 });
        assert_eq!(&evict[14..], &[signed[14] + 1, 5]);
        assert_eq!(PROTO_VERSION, 1);
    }

    /// Parallel fetch (docs/PARALLEL_FETCH_PLAN.md, option C) was appended: every old host call
    /// and reply keeps its variant number and bytes, the new ones take the next numbers, and they
    /// survive a round trip as frames and through the cell mailbox.
    #[test]
    fn parallel_fetch_variants_are_appended_and_roundtrip() {
        use cell::{CellIn, CellOut};
        let call = |c: HostCall| encode(0, &Frame::HostCall { call_id: 1, call: c });
        let reply = |r: HostReply| encode(0, &Frame::HostCallResult { call_id: 1, result: Ok(r) });
        // Frame header (14) + Frame variant + call_id (1): the HostCall variant is byte 16.
        let head = ReqHead { method: "GET".into(), url: "https://a.example/".into(), headers: vec![] };
        let http = call(HostCall::HttpFetch { head: head.clone(), body: vec![], timeout_ms: None });
        assert_eq!(http[16], 17, "HttpFetch keeps its number");
        assert_eq!(&call(HostCall::Sleep { us: 5 })[16..], &[18, 5], "Sleep keeps its bytes");
        let start = call(HostCall::FetchStart { head: head.clone(), body: vec![], timeout_ms: None });
        assert_eq!(start[16], 19);
        assert_eq!(&start[17..], &http[17..], "FetchStart carries what HttpFetch carries");
        assert_eq!(&call(HostCall::FetchWait { ids: vec![1, 2], timeout_ms: 7 })[16..], &[20, 2, 1, 2, 7]);
        assert_eq!(&call(HostCall::FetchDrop { id: 3 })[16..], &[21, 3]);
        let resp = reply(HostReply::HttpResp { head: RespHead { status: 200, headers: vec![] }, body: b"x".to_vec() });
        // Frame variant + call_id + Ok tag: the HostReply variant is byte 17.
        assert_eq!(&resp[17..], &[4, 200, 1, 0, 1, b'x'], "HttpResp keeps its bytes");
        assert_eq!(&reply(HostReply::Unit)[17..], &[0]);
        let done = reply(HostReply::FetchDone { id: 2, result: Ok((RespHead { status: 200, headers: vec![] }, b"x".to_vec())) });
        assert_eq!(&done[17..], &[5, 2, 0, 200, 1, 0, 1, b'x']);
        assert_eq!(&reply(HostReply::FetchDone { id: 2, result: Err(ErrCode::Denied) })[17..], &[5, 2, 1, 2]);

        assert_eq!(HostCall::FetchStart { head: head.clone(), body: vec![], timeout_ms: None }.class(), OpClass::Fetch);
        assert_eq!(HostCall::FetchWait { ids: vec![], timeout_ms: 0 }.class(), OpClass::Local);
        assert_eq!(HostCall::FetchDrop { id: 0 }.class(), OpClass::Local);

        let frames = vec![
            Frame::HostCall { call_id: 4, call: HostCall::FetchStart { head: head.clone(), body: b"p".to_vec(), timeout_ms: Some(900) } },
            Frame::HostCallResult { call_id: 4, result: Ok(HostReply::Int(1)) },
            Frame::HostCall { call_id: 5, call: HostCall::FetchWait { ids: vec![1, 2, u32::MAX], timeout_ms: u64::MAX } },
            Frame::HostCallResult {
                call_id: 5,
                result: Ok(HostReply::FetchDone {
                    id: 2,
                    result: Ok((RespHead { status: 404, headers: vec![("a".into(), "b".into())] }, b"body".to_vec())),
                }),
            },
            Frame::HostCallResult { call_id: 6, result: Ok(HostReply::FetchDone { id: 1, result: Err(ErrCode::Timeout) }) },
            Frame::HostCall { call_id: 7, call: HostCall::FetchDrop { id: 9 } },
        ];
        for (i, f) in frames.iter().enumerate() {
            let b = encode(i as u64, f);
            assert_eq!(decode(&b), Ok((i as u64, f.clone(), b.len())));
        }
        let out = CellOut::HostCall { call_id: 1, call: HostCall::FetchWait { ids: vec![3], timeout_ms: 10 } };
        assert_eq!(postcard::from_bytes::<CellOut>(&postcard::to_allocvec(&out).unwrap()).unwrap(), out);
        let inn = CellIn::Result { result: Ok(HostReply::FetchDone { id: 3, result: Err(ErrCode::Limit) }) };
        assert_eq!(postcard::from_bytes::<CellIn>(&postcard::to_allocvec(&inn).unwrap()).unwrap(), inn);
        // The headers of a finished request obey the same pair limit as any response head.
        let many = RespHead { status: 200, headers: vec![(alloc::string::String::new(), alloc::string::String::new()); MAX_PAIRS + 1] };
        let f = Frame::HostCallResult { call_id: 1, result: Ok(HostReply::FetchDone { id: 1, result: Ok((many, vec![])) }) };
        assert_eq!(decode(&encode(0, &f)), Err(DecodeError::Malformed));
    }

    #[test]
    fn mailbox_parts_are_appended_and_the_old_messages_keep_their_bytes() {
        use cell::{CellIn, CellOut};
        // the variants a cell image built before the parts knows: the same first byte as ever
        let tag = |b: Vec<u8>| b[0];
        assert_eq!(tag(postcard::to_allocvec(&CellIn::Result { result: Err(ErrCode::Limit) }).unwrap()), 1);
        assert_eq!(tag(postcard::to_allocvec(&CellIn::Continue).unwrap()), 2);
        assert_eq!(tag(postcard::to_allocvec(&CellOut::Log { level: 1, text: vec![] }).unwrap()), 1);
        assert_eq!(postcard::to_allocvec(&CellIn::Continue).unwrap(), vec![2]);
        assert_eq!(postcard::to_allocvec(&CellIn::More).unwrap(), vec![4]);
        assert_eq!(postcard::to_allocvec(&CellOut::More).unwrap(), vec![4]);
        // the encoders that take the data by reference write the variant's own bytes
        for (total, offset, n) in [(1u32, 0u32, 1usize), (300, 127, 128), (11 << 20, 10 << 20, cell::PART_OUT), (u32::MAX, u32::MAX, 0)] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let out = CellOut::Part { total, offset, data: data.clone() };
            assert_eq!(cell::part_out(total, offset, &data), postcard::to_allocvec(&out).unwrap());
            assert_eq!(postcard::from_bytes::<CellOut>(&cell::part_out(total, offset, &data)).unwrap(), out);
            let inn = CellIn::Part { total, offset, data: data.clone() };
            assert_eq!(cell::part_in(total, offset, &data), postcard::to_allocvec(&inn).unwrap());
            assert_eq!(postcard::from_bytes::<CellIn>(&cell::part_in(total, offset, &data)).unwrap(), inn);
        }
        // the largest part either way fits the mailbox (1 MiB less its 64-byte control block)
        let mbox = (1usize << 20) - 64;
        assert!(cell::part_in(u32::MAX, u32::MAX, &vec![0; cell::PART_IN_MAX]).len() <= mbox);
        assert!(cell::part_out(u32::MAX, u32::MAX, &vec![0; cell::PART_OUT]).len() <= mbox);
    }

    #[test]
    fn a_cell_message_cut_into_mailbox_parts_is_the_same_message() {
        use cell::{CellIn, CellOut};
        // a KvPut of 1 MiB: the call the mailbox could not take whole (GAPS D1b)
        let value: Vec<u8> = (0..1usize << 20).map(|i| (i % 253) as u8).collect();
        let out = CellOut::HostCall { call_id: 4, call: HostCall::KvPut { ns: b"default".to_vec(), key: b"big".to_vec(), value: value.clone(), opts: vec![] } };
        let bytes = postcard::to_allocvec(&out).unwrap();
        assert!(bytes.len() > (1 << 20) - 64, "this one needs parts");
        let mut a = cont::Assembly::new(bytes.len());
        let mut whole = None;
        for (off, n) in cont::pieces(bytes.len(), cell::PART_OUT) {
            // what the cell writes and the manager decodes
            let part = cell::part_out(bytes.len() as u32, off as u32, &bytes[off..off + n]);
            let CellOut::Part { total, offset, data } = postcard::from_bytes(&part).unwrap() else { panic!() };
            match a.push(total as usize, offset as usize, &data) {
                cont::Push::More => {}
                cont::Push::Whole(v) => whole = Some(v),
                x => panic!("{x:?}"),
            }
        }
        assert_eq!(postcard::from_bytes::<CellOut>(&whole.unwrap()).unwrap(), out);
        // and its answer on the way back: a KvGet of the same value
        let inn = CellIn::Result { result: Ok(HostReply::Bytes(value)) };
        let bytes = postcard::to_allocvec(&inn).unwrap();
        let mut a = cont::Assembly::new(cell::IN_MAX);
        let mut whole = None;
        for (off, n) in cont::pieces(bytes.len(), cell::PART_IN_MAX) {
            let CellIn::Part { total, offset, data } = postcard::from_bytes(&cell::part_in(bytes.len() as u32, off as u32, &bytes[off..off + n])).unwrap() else { panic!() };
            if let cont::Push::Whole(v) = a.push(total as usize, offset as usize, &data) {
                whole = Some(v);
            }
        }
        assert_eq!(postcard::from_bytes::<CellIn>(&whole.unwrap()).unwrap(), inn);
    }

    #[test]
    fn an_invoke_is_its_prefix_and_then_the_body_as_it_is() {
        use cell::CellIn;
        let limits = InvokeLimits { cpu_us: 50_000, wall_us: 30_000_000, mem_bytes: 128 << 20 };
        let env = vec![(b"A".to_vec(), b"1".to_vec()), (b"LONG".to_vec(), vec![b'x'; 300])];
        let head = br#"{"headers":[],"method":"POST","url":"https://a.spark.test/up"}"#.to_vec();
        for n in [0usize, 1, 127, 128, 16_383, 16_384, 1 << 20, (10 << 20) + 1] {
            let body: Vec<u8> = (0..n).map(|i| (i % 249) as u8).collect();
            let mut stream = cell::invoke_prefix(&limits, &[9; 32], 1_700_000_000_000_000_000, &env, &head, n);
            stream.extend_from_slice(&body);
            let whole = CellIn::Invoke { limits: limits.clone(), seed: [9; 32], realtime_ns: 1_700_000_000_000_000_000, env: env.clone(), head: head.clone(), body };
            assert_eq!(stream, postcard::to_allocvec(&whole).unwrap(), "body of {n} bytes");
        }
    }

    #[test]
    fn the_head_of_a_large_done_reads_from_its_first_part() {
        use cell::CellOut;
        let usage = Usage { cpu_us: 1234, wall_us: 99_999, hostcalls: 3, mem_peak_bytes: 5 << 20, ..Default::default() };
        let head = br#"{"status":200,"headers":[["content-type","application/octet-stream"]]}"#.to_vec();
        for n in [0usize, 1, 200, cell::PART_OUT, 3 << 20] {
            let body: Vec<u8> = (0..n).map(|i| (i % 247) as u8).collect();
            let done = CellOut::Done { outcome: Outcome::Ok, usage, response: Some((head.clone(), body.clone())), error: None, runtime_init_us: 7, heap_bytes: 1 << 20 };
            let bytes = postcard::to_allocvec(&done).unwrap();
            let first = &bytes[..bytes.len().min(cell::PART_OUT)];
            let h = cell::done_head(first).expect("a Done with a response");
            assert_eq!((h.outcome, h.usage, &h.head, h.body_len), (Outcome::Ok, usage, &head, n));
            assert_eq!(&bytes[h.body_at..h.body_at + n], &body[..]);
            assert!(bytes.len() - h.body_at - n <= cell::DONE_TAIL_MAX);
        }
        // not a Done, a Done without a response, a head that does not end in the first part, noise
        let no = |b: &[u8]| assert_eq!(cell::done_head(b), None);
        no(&postcard::to_allocvec(&CellOut::Log { level: 1, text: b"x".to_vec() }).unwrap());
        no(&postcard::to_allocvec(&CellOut::Done { outcome: Outcome::Trap, usage, response: None, error: Some("boom".into()), runtime_init_us: 0, heap_bytes: 0 }).unwrap());
        let long = CellOut::Done { outcome: Outcome::Ok, usage, response: Some((vec![b'h'; 4096], vec![1; 10])), error: None, runtime_init_us: 0, heap_bytes: 0 };
        no(&postcard::to_allocvec(&long).unwrap()[..2000]);
        no(&[]);
        no(&[2]);
        no(&[2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        for i in 0..64u8 {
            let _ = cell::done_head(&[2, i, i.wrapping_mul(7), 1, 1, 0xff, i, 0x80, 0x80, 1]);
        }
    }

    #[test]
    fn hostile_input_does_not_panic() {
        assert_eq!(decode(&[1, 2]), Err(DecodeError::Short));
        assert_eq!(decode(&u32::MAX.to_le_bytes()), Err(DecodeError::TooBig));
        let mut f = encode(1, &Frame::Cancel);
        f[4] = 9; // wrong version
        assert_eq!(decode(&f), Err(DecodeError::Version(9)));
        // every truncation and every single-byte corruption must be handled
        let good = encode(5, &Frame::HostCall { call_id: 1, call: HostCall::AiChat { req: b"{\"m\":1}".to_vec() } });
        for cut in 0..good.len() {
            let _ = decode(&good[..cut]);
        }
        for i in 0..good.len() {
            for b in [0u8, 1, 0x7f, 0x80, 0xff] {
                let mut x = good.clone();
                x[i] = b;
                let _ = decode(&x);
            }
        }
    }

    /// docs/FUZZING.md, findings 13 and 14: a list of pairs longer than `MAX_PAIRS` is not decoded,
    /// wherever it sits; one of `MAX_PAIRS` is.
    #[test]
    fn a_chain_and_the_log_lines_are_bounded_too() {
        // GAPS Z1 fuzzing (10.11): `EdgeCert.chain` was a plain list (24 bytes of heap for each
        // empty certificate of one byte), `EdgeLog.lines` a list of up to MAX_PAIRS inside a list
        // of up to MAX_PAIRS logs. Both are refused past their bound now, before any allocation.
        for (n, ok) in [(1, true), (MAX_PAIRS, true), (MAX_PAIRS + 1, false)] {
            let f = Frame::EdgeCert { chain: vec![vec![7u8]; n] };
            let bytes = encode(4, &f);
            let want = if ok { Ok((4, f, bytes.len())) } else { Err(DecodeError::Malformed) };
            assert_eq!(decode(&bytes), want, "{n} certificates");
        }
        let log = |n: usize| EdgeLog { deploy: 1, at_ns: 2, method: "GET".into(), path: "/".into(), outcome: Outcome::Ok, status: 200, wall_us: 3, cpu_us: 4, lines: vec![(1, alloc::string::String::from("x")); n], trap: None };
        for (n, ok) in [(0, true), (EDGE_LOG_LINES, true), (EDGE_LOG_LINES + 1, false), (MAX_PAIRS, false)] {
            let f = Frame::EdgeUsageReply { items: vec![], logs: vec![log(n), log(1)], logs_dropped: 0 };
            let bytes = encode(5, &f);
            let want = if ok { Ok((5, f, bytes.len())) } else { Err(DecodeError::Malformed) };
            assert_eq!(decode(&bytes), want, "{n} log lines");
        }
        // A frame of empty certificates as large as a frame may be: refused, and on the way it
        // holds no more than the bounded list (the empty vectors are 24 bytes each).
        let mut big = encode(6, &Frame::EdgeCert { chain: vec![] });
        let n = 1usize << 20;
        let at = big.len() - 1;
        big.truncate(at);
        let mut c = n;
        while c >= 0x80 {
            big.push(c as u8 | 0x80);
            c >>= 7;
        }
        big.push(c as u8);
        big.resize(big.len() + n, 0);
        let len = (big.len() - 4) as u32;
        big[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(decode(&big), Err(DecodeError::Malformed));
    }

    #[test]
    fn a_list_of_more_than_max_pairs_is_refused() {
        use alloc::string::String;
        use cell::{CellIn, CellOut};
        let limits = InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 };
        for (n, ok) in [(0, true), (1, true), (MAX_PAIRS, true), (MAX_PAIRS + 1, false), (4 * MAX_PAIRS, false)] {
            let req = ReqHead { method: "GET".into(), url: "/".into(), headers: vec![(String::from("a"), String::new()); n] };
            let resp = RespHead { status: 200, headers: vec![(String::new(), String::from("b")); n] };
            let env = vec![(b"K".to_vec(), Vec::new()); n];
            assert_eq!(head_from_bytes::<ReqHead>(&head_to_bytes(&req)).is_some(), ok, "ReqHead, {n} headers");
            assert_eq!(head_from_bytes::<RespHead>(&head_to_bytes(&resp)).is_some(), ok, "RespHead, {n} headers");
            let frames = [
                Frame::Invoke { deploy: 1, limits: limits.clone(), seed: [0; 32], realtime_ns: 0, env: env.clone(), head: vec![], body: vec![] },
                Frame::HostCall { call_id: 1, call: HostCall::HttpFetch { head: req.clone(), body: vec![], timeout_ms: None } },
                Frame::HostCallResult { call_id: 1, result: Ok(HostReply::HttpResp { head: resp.clone(), body: vec![] }) },
                Frame::StatsReply { items: vec![(b"cells_live".to_vec(), 3); n] },
            ];
            for f in frames {
                let bytes = encode(3, &f);
                let want = if ok { Ok((3, f, bytes.len())) } else { Err(DecodeError::Malformed) };
                assert_eq!(decode(&bytes), want, "{n} pairs");
            }
            let out = CellOut::HostCall { call_id: 1, call: HostCall::HttpFetch { head: req, body: vec![], timeout_ms: None } };
            assert_eq!(postcard::from_bytes::<CellOut>(&postcard::to_allocvec(&out).unwrap()).is_ok(), ok, "CellOut, {n} headers");
            let ins = [
                CellIn::Invoke { limits: limits.clone(), seed: [0; 32], realtime_ns: 0, env, head: vec![], body: vec![] },
                CellIn::Result { result: Ok(HostReply::HttpResp { head: resp, body: vec![] }) },
            ];
            for m in ins {
                assert_eq!(postcard::from_bytes::<CellIn>(&postcard::to_allocvec(&m).unwrap()).is_ok(), ok, "CellIn, {n} pairs");
            }
        }
    }

    /// The inputs of findings 13 and 14 themselves: a cell's mailbox (1 MiB) and a gateway's frame
    /// (16 MiB) of nothing but empty pairs, and a count with nothing behind it. (How little heap
    /// the refusal takes is measured by `fuzz/`: `smoke --amp`, and the `proto` target.)
    #[test]
    fn a_mailbox_or_a_frame_full_of_empty_pairs_is_refused() {
        use cell::CellOut;
        fn varint(mut n: u64, out: &mut Vec<u8>) {
            while n >= 0x80 {
                out.push(n as u8 | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
        }
        // `message(0)` ends with the empty list and `tail` more bytes: the same message with `n`
        // empty pairs (or with the count alone, `filled` = false), as the encoder would write it.
        fn with_pairs(empty: &[u8], tail: usize, n: u64, filled: bool) -> Vec<u8> {
            let at = empty.len() - tail - 1;
            assert_eq!(empty[at], 0);
            let mut out = empty[..at].to_vec();
            varint(n, &mut out);
            if filled {
                out.resize(out.len() + 2 * n as usize, 0);
            }
            out.extend_from_slice(&empty[at + 1..]);
            out
        }
        fn framed(payload: &[u8]) -> Vec<u8> {
            let mut out = ((10 + payload.len()) as u32).to_le_bytes().to_vec();
            out.extend_from_slice(&PROTO_VERSION.to_le_bytes());
            out.extend_from_slice(&7u64.to_le_bytes());
            out.extend_from_slice(payload);
            out
        }
        let cell_out = |n: usize| {
            let head = ReqHead { method: "".into(), url: "".into(), headers: vec![Default::default(); n] };
            postcard::to_allocvec(&CellOut::HostCall { call_id: 0, call: HostCall::HttpFetch { head, body: vec![], timeout_ms: None } }).unwrap()
        };
        let invoke = |n: usize| {
            let limits = InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 };
            postcard::to_allocvec(&Frame::Invoke { deploy: 1, limits, seed: [0; 32], realtime_ns: 0, env: vec![Default::default(); n], head: vec![], body: vec![] }).unwrap()
        };
        // The splice is what the encoder writes.
        assert_eq!(with_pairs(&cell_out(0), 2, 300, true), cell_out(300));
        assert_eq!(with_pairs(&invoke(0), 2, 300, true), invoke(300));
        assert!(postcard::from_bytes::<CellOut>(&with_pairs(&cell_out(0), 2, MAX_PAIRS as u64, true)).is_ok());
        assert!(decode(&framed(&with_pairs(&invoke(0), 2, MAX_PAIRS as u64, true))).is_ok());

        // Finding 13: the mailbox of a cell, 1 MiB less its header, full of empty header pairs.
        const MAILBOX: usize = (1 << 20) - 64;
        let msg = with_pairs(&cell_out(0), 2, ((MAILBOX - 32) / 2) as u64, true);
        assert!(msg.len() <= MAILBOX && msg.len() > MAILBOX - 64);
        assert!(postcard::from_bytes::<CellOut>(&msg).is_err());
        // Finding 14: the largest frame, full of empty variables.
        let frame = framed(&with_pairs(&invoke(0), 2, ((MAX_FRAME - 128) / 2) as u64, true));
        assert!(frame.len() <= 4 + MAX_FRAME && frame.len() > MAX_FRAME - 128);
        assert_eq!(decode(&frame), Err(DecodeError::Malformed));
        // A count and nothing behind it.
        for n in [MAX_PAIRS as u64 + 1, 1 << 20, 1 << 40, u64::MAX] {
            assert!(postcard::from_bytes::<CellOut>(&with_pairs(&cell_out(0), 2, n, false)).is_err(), "{n}");
            assert_eq!(decode(&framed(&with_pairs(&invoke(0), 2, n, false))), Err(DecodeError::Malformed), "{n}");
        }
        // Truncated SyncHeld claiming SYNC_HELD_MAX and NodeUsage claiming MAX_PAIRS logs:
        // refused cleanly without reserving the full claimed vector up front.
        let sync_tag = encode(1, &Frame::SyncHeld { held: vec![] })[HDR];
        let mut trunc_sync = vec![sync_tag];
        varint(SYNC_HELD_MAX as u64, &mut trunc_sync);
        assert_eq!(decode(&framed(&trunc_sync)), Err(DecodeError::Malformed));

        let usage_tag = encode(1, &Frame::NodeUsage { seq: 0, items: vec![], kv: vec![], logs: vec![], logs_dropped: 0 })[HDR];
        let mut trunc_usage = vec![usage_tag, 1, 0, 0];
        varint(MAX_PAIRS as u64, &mut trunc_usage);
        assert_eq!(decode(&framed(&trunc_usage)), Err(DecodeError::Malformed));
    }

    #[test]
    fn heads_roundtrip_and_reject_garbage() {
        let h = ReqHead { method: "GET".into(), url: "https://x.spark.local/a?b=1".into(), headers: vec![("x-a".into(), "1".into())] };
        assert_eq!(head_from_bytes::<ReqHead>(&head_to_bytes(&h)), Some(h));
        let r = RespHead { status: 404, headers: vec![] };
        assert_eq!(head_from_bytes::<RespHead>(&head_to_bytes(&r)), Some(r));
        assert_eq!(head_from_bytes::<RespHead>(b"{\"status\":200}"), None);
        assert_eq!(head_from_bytes::<RespHead>(&[]), None);
    }

    #[test]
    fn err_codes_roundtrip() {
        for e in [
            ErrCode::NotFound,
            ErrCode::BadArg,
            ErrCode::Denied,
            ErrCode::Limit,
            ErrCode::TooLarge,
            ErrCode::Timeout,
            ErrCode::Unavailable,
            ErrCode::Conflict,
            ErrCode::Internal,
        ] {
            assert_eq!(ErrCode::from_code(e.code()), Some(e));
        }
    }
}

/// The bare bearer of a request head's `Authorization` (`Bearer <value>`, case-insensitive),
/// whichever form the head is in: the postcard [`spark_proto::ReqHead`] of components or the
/// gateway's JSON `{"headers": [[k, v], …]}` of core modules (read without a JSON crate: the
/// header's value is a plain string, a value with escapes is not a bearer we use). Empty or absent
/// → `None`.
pub fn request_bearer(head: &[u8]) -> Option<Vec<u8>> {
    let value: Vec<u8> = match head_from_bytes::<ReqHead>(head) {
        Some(h) => h.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization"))?.1.clone().into_bytes(),
        None => json_header_value(head, b"authorization")?,
    };
    let v = value.trim_ascii();
    let t = v.get(..7).filter(|p| p.eq_ignore_ascii_case(b"bearer ")).map(|_| v[7..].trim_ascii())?;
    (!t.is_empty()).then(|| t.to_vec())
}

/// The value of header `name` in a JSON head `{"headers": [["name", "value"], …]}`: the first pair
/// whose name matches case-insensitively; a value with a backslash escape → `None`.
fn json_header_value(head: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    #[cfg_attr(kani, kani::loop_invariant(i <= head.len()))]
    while i < head.len() {
        // A string token: `"…"` with no escapes (a header name never has any).
        if head[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        let mut escaped = false;
        #[cfg_attr(kani, kani::loop_invariant(start <= j && j <= head.len() + 1 && start <= head.len()))]
        while j < head.len() && head[j] != b'"' {
            if head[j] == b'\\' {
                escaped = true;
                j += 2;
            } else {
                j += 1;
            }
        }
        if j >= head.len() {
            return None;
        }
        let token = &head[start..j];
        i = j + 1;
        if escaped || !token.eq_ignore_ascii_case(name) {
            continue;
        }
        // `"name"` followed by `,` and the value string: a pair. (`"name":` would be an object key,
        // not a header; the request's own JSON values are never header pairs.)
        let mut k = i;
        #[cfg_attr(kani, kani::loop_invariant(k <= head.len()))]
        while k < head.len() && (head[k] == b' ' || head[k] == b'\n' || head[k] == b'\r' || head[k] == b'\t') {
            k += 1;
        }
        if head.get(k) != Some(&b',') {
            continue;
        }
        k += 1;
        #[cfg_attr(kani, kani::loop_invariant(k <= head.len()))]
        while k < head.len() && (head[k] == b' ' || head[k] == b'\n' || head[k] == b'\r' || head[k] == b'\t') {
            k += 1;
        }
        if head.get(k) != Some(&b'"') {
            continue;
        }
        let vs = k + 1;
        let mut ve = vs;
        #[cfg_attr(kani, kani::loop_invariant(1 <= vs && vs <= ve && ve <= head.len()))]
        while ve < head.len() && head[ve] != b'"' {
            if head[ve] == b'\\' {
                return None;
            }
            ve += 1;
        }
        return (ve < head.len()).then(|| head[vs..ve].to_vec());
    }
    None
}

#[cfg(test)]
mod bearer_tests {
    use super::request_bearer;
    use alloc::vec::Vec;

    #[test]
    fn the_bearer_is_read_from_both_head_forms() {
        let json = br#"{"method":"POST","url":"https://a.b/x","headers":[["content-type","application/json"],["Authorization","Bearer  abc.def "],["x","y"]]}"#;
        assert_eq!(request_bearer(json), Some(Vec::from(&b"abc.def"[..])));
        assert_eq!(request_bearer(br#"{"method":"GET","url":"/","headers":[["authorization","Basic abc"]]}"#), None);
        assert_eq!(request_bearer(br#"{"method":"GET","url":"/","headers":[["authorization","Bearer "]]}"#), None);
        assert_eq!(request_bearer(br#"{"method":"GET","url":"/","headers":[["x-authorization","Bearer no"]]}"#), None);
        assert_eq!(request_bearer(br#"{"method":"GET","url":"/","headers":[["authorization","Bearer a\"b"]]}"#), None);
        assert_eq!(request_bearer(br#"{"method":"GET","url":"/?authorization=1","headers":[]}"#), None);
        let typed = super::head_to_bytes(&super::ReqHead { method: "GET".into(), url: "https://a.b/".into(), headers: alloc::vec![("authorization".into(), "bearer t0k".into())] });
        assert_eq!(request_bearer(&typed), Some(Vec::from(&b"t0k"[..])));
    }
}
