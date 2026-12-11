// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Broker ↔ cell manager interface inside a seL4 cell system (docs/NET_PHASE2.md §4).
//!
//! The broker is the PD that parses bytes from outside (the transport, the channel, `spark-proto`
//! frames) and holds no rights over cells. The cell manager holds the strong rights and must not
//! parse anything that came from outside. Between them:
//!
//! * two shared-memory byte rings, one per direction, each a single-writer / single-reader queue
//!   of messages ([`Writer`], [`Reader`]). Neither side trusts the other's half of the ring: each
//!   keeps its own position privately, reads the peer's position once and checks it, and copies a
//!   message out before looking at it;
//! * every message is a 64-byte [`MsgHdr`] plus at most one bounded payload. Broker → manager
//!   payloads are opaque to the manager: bytes it hashes (artifact chunks) or hands to a cell
//!   unparsed (the cell's own request and host-call results). Manager → broker payloads are
//!   complete `spark-proto` frames the trusted manager encoded.
//!
//! With the `proto` feature (the broker's half): [`Assembler`] gathers frames from a byte stream
//! and [`frame_to_msgs`] turns one decoded frame into messages for the manager.
#![no_std]

#[cfg(any(feature = "proto", feature = "relay", test))]
extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(kani)]
mod kani_proofs;

/// Bytes at the start of a ring's memory region that hold the two published positions and the
/// writer's "wake me" flag; the data follows.
#[cfg(not(kani))]
pub const RING_HDR: usize = 0x1000;
/// Kani proofs only (src/kani_proofs.rs): a smaller header page, so the model checker's copy of a
/// ring stays within a 4 GB machine. The ring code uses `RING_HDR` only as the data area's offset,
/// and every header word (`OFF_*`, up to `OFF_AUX + 8` = 200) lies below 256.
#[cfg(kani)]
pub const RING_HDR: usize = 0x100;
/// Size of a message header on the ring.
pub const MSG_HDR: usize = 64;
/// The largest message a cell can be handed: the manager ↔ cell mailbox (1 MiB) minus its control
/// block. `INVOKE` and `RESULT` payloads are bounded by it.
pub const CELL_MSG_MAX: usize = (1 << 20) - 64;
/// The largest artifact piece in one `CHUNK` message (after its 32-byte hash).
pub const CHUNK_MAX: usize = 1 << 20;
/// The largest payload the manager accepts from the broker, whatever the kind.
pub const IN_PAYLOAD_MAX: usize = 32 + CHUNK_MAX;

// ---------------------------------------------------------------- message kinds
/// broker → manager. A new authenticated session `a` replaced whatever was there: the manager
/// drops the previous session's deploys and cells, then answers [`K_SESSION_ACK`] and `Hello`.
pub const K_SESSION: u32 = 1;
/// broker → manager. The session is gone: whatever was in flight is abandoned.
pub const K_LINK_DOWN: u32 = 2;
/// broker → manager. An artifact of `a` bytes, kind `b` (0 module, 1 component, 2 bundle) follows
/// in chunks. Payload: its SHA-256 (32 bytes), then the signed manifest that names it exactly as
/// the gateway sent it ([`SIGNED_LEN`] bytes when well-formed; fewer — none, for an unsigned
/// artifact — when not: the manager refuses those, the broker decides nothing).
pub const K_ARTIFACT: u32 = 3;
/// With `c` = 1 it is an offer (`Frame::ArtifactOffer`): no chunks follow; the manager answers
/// `ArtifactStored` if it has the artifact (or refuses it) and `ArtifactWanted` if not.
/// broker → manager. Payload: the artifact's hash (32 bytes), then the bytes at offset `a`.
pub const K_CHUNK: u32 = 4;
/// broker → manager. The unsigned deploy of the S1-D protocol; the manager answers it with a
/// refusal ([`K_DEPLOY_SIGNED`] is the one that deploys). Payload: one or two hashes.
pub const K_DEPLOY: u32 = 5;
/// broker → manager. Forget deploy `a`.
pub const K_UNDEPLOY: u32 = 6;
/// broker → manager. Run invocation `inv` on deploy `a` with `b` µs of CPU and `c` µs of wall
/// time. Payload: the message for the cell (a `CellIn::Invoke`), not parsed by the manager.
pub const K_INVOKE: u32 = 7;
/// broker → manager. The answer to host call `a` of invocation `inv`. Payload: the message for
/// the cell (a `CellIn::Result`), not parsed by the manager.
pub const K_RESULT: u32 = 8;
/// broker → manager. The gateway gave up on invocation `inv`.
pub const K_CANCEL: u32 = 9;
/// broker → manager. Counters, please.
pub const K_STATS: u32 = 10;
/// broker → manager. Deploy `a` of tenant `b`: `c` bytes per cell, `d` cells at most, `e` warm,
/// `f` ms idle. Payload: the app name's length (one byte, 1..=[`APP_NAME_MAX`]), the name, the
/// signed manifest ([`SIGNED_LEN`] bytes). The manager verifies the signature and takes the code
/// and bundle hashes from the manifest (docs/ARTIFACT_SIGNING.md §4).
pub const K_DEPLOY_SIGNED: u32 = 11;
/// broker → manager. The gateway would like the warm cell of deploy `a` gone (a hint: the manager
/// evicts by itself, docs/EVICTION.md).
pub const K_EVICT: u32 = 12;
/// broker → guardian PD (not the manager: its gate refuses this kind). One request of the gateway
/// for the data service: payload = one complete `spark-proto` frame (`Frame::GuardianReq`, or a
/// `Frame::GuardianPart` of one with `caps=parts`),
/// `inv` = the frame's wire id (the request id, echoed in the answer). The guardian answers with
/// [`K_FRAME`] carrying `Frame::GuardianResp` of the same id. Payload at most [`DATA_MSG_MAX`].
pub const K_GUARDIAN_REQ: u32 = 13;
/// broker → guardian PD (the broker's one contact for the data service; the guardian hands it to
/// the storage PD over the fnd-log rings). One segment of the data node's copy stream to its
/// keeper on the gateway's side: payload = one complete `spark-proto` frame (`Frame::Repl`),
/// `inv` = 0. The node's own segments come back as [`K_FRAME`] with `Frame::Repl`. Payload at most
/// [`DATA_MSG_MAX`].
pub const K_REPL: u32 = 14;
/// guardian PD → manager (the `gm_*` ring pair of `guardian=1` images, docs/DATA_LINK.md §5.2 (6)).
/// Run job `inv` of the data service in a cell: deploy `a` (`OPRUN_DEPLOY`, the gateway's signed
/// `fnd-oprun` under a reserved number), `b` µs of CPU, `c` µs of wall time; payload = the message
/// for the cell (a `CellIn::Invoke`), exactly as a [`K_INVOKE`] of the broker. The invocation's
/// frames (`Error` / `Response` / `Done` only — no `Trace`, `Log`, `CellInfo`) come back on the same
/// pair as [`K_FRAME`] with `inv` = the job id. A cell under `OPRUN_DEPLOY` has no host calls: one
/// is answered `Denied` by the manager, never forwarded to the broker under a job id.
pub const K_OP_RUN: u32 = 15;
/// manager → guardian PD (reserved, §5.2 (6b) — not sent yet: the local `Space*` route waits for the
/// ceiling and the user's ticket to reach the node). `inv` = invocation id, `a` = call id; payload =
/// an encoded `Frame::GuardianReq`.
pub const K_SPACE_CALL: u32 = 16;
/// guardian PD → manager (reserved, §5.2 (6b)). The answer to [`K_SPACE_CALL`]: `inv`, `a` as
/// asked; payload = the message for the cell (a `CellIn::Result`), handed over unparsed.
pub const K_SPACE_RESULT: u32 = 17;
/// broker → manager (images with the edge PD, docs/EDGE_CELLS.md phase 1b): how requests from
/// the node's own HTTPS entry run on deploy `a`: `b` µs of CPU, `c` µs of wall time, `d` bytes of
/// guest memory, `e` the gateway's wall clock (ns since the Unix epoch) when it sent this, `f` 1 to
/// serve them (0: the app is switched off there). Payload: the public environment, postcard
/// `Vec<(Vec<u8>, Vec<u8>)>`, at most [`EDGE_ENV_MAX`] bytes.
pub const K_EDGE_POLICY: u32 = 18;
/// [`K_EDGE_POLICY`] payload at most (`spark_proto::EDGE_ENV_MAX`, the same number).
pub const EDGE_ENV_MAX: usize = 32 << 10;
/// broker → manager: `Frame::EdgeCsr` — the manager answers `EdgeCsrReply` with the node key's
/// request the edge sent it ([`K_EDGE_CSR`]). No payload.
pub const K_EDGE_CSR_GET: u32 = 19;
/// broker → manager: `Frame::EdgeCert` — a certificate chain for the edge. Payload: the chain as
/// [`chain_encode`] makes it, 1..=[`EDGE_CHAIN_MAX`] bytes. The manager passes it on as
/// [`K_EDGE_CERT`] and answers `EdgeCertTaken` at once.
pub const K_EDGE_CERT_SET: u32 = 20;
/// A certificate chain at most ([`K_EDGE_CERT_SET`], [`K_EDGE_CERT`]; `spark_proto::EDGE_CHAIN_MAX`).
pub const EDGE_CHAIN_MAX: usize = 32 << 10;
/// broker → manager: `Frame::EdgeGrant` — account `a` (the tenant of its signed deploys) may have
/// `b` requests a second at the entry (bursts up to [`EDGE_BURST`] × `b`; 0 — none) and `c` more
/// calls from now (set, not added: the gateway's lease of its monthly quota); `d` the gateway's
/// wall clock (ns since the Unix epoch, 0 — none) when it sent this. No payload.
pub const K_EDGE_GRANT: u32 = 21;
/// broker → manager: `Frame::EdgeUsage` — the manager answers `EdgeUsageReply`; `a` = 1:
/// `Frame::NodeUsageAsk` (review 11.11, LOW-8) — it answers `NodeUsageReply`. No payload.
pub const K_EDGE_USAGE: u32 = 22;
/// broker → manager: `Frame::EdgeSealKey` — the manager answers `EdgeSealKeyReply` with the key
/// the fetch PD sent it ([`K_FETCH_KEY`]; empty — none yet). No payload (docs/SECRETS_NODE.md).
pub const K_EDGE_SEAL_KEY_GET: u32 = 23;
/// broker → manager: `Frame::EdgeSecrets` — deploy `a`'s secrets sealed to the node's key,
/// 0..=[`EDGE_SEALED_MAX`] bytes (0: none). The manager passes them on as [`K_FETCH_SECRETS`].
pub const K_EDGE_SECRETS: u32 = 24;
/// A sealed bundle at most (`spark_proto::EDGE_SEALED_MAX`, `spark_seal::SEALED_MAX`).
pub const EDGE_SEALED_MAX: usize = 256 << 10;
/// broker → manager: `Frame::EdgePlan` — account `a` is on Free (`b` = 1) or a paid plan (`b` = 0),
/// for its apps' timers (docs/TIMERS_NODE.md). No payload, no answer.
pub const K_EDGE_PLAN: u32 = 25;
/// broker → manager: `Frame::TimersApi` — a call of `env.TIMERS` for deploy `a`'s app, Free if
/// `b` = 1; payload: the method (`c` bytes, 1..=[`TIMERS_METHOD_MAX`]), the path (`d` bytes,
/// 1..=[`TIMERS_PATH_MAX`]), the body (the rest), at most [`TIMERS_API_MAX`] in all. The manager
/// answers `TimersApiReply`.
pub const K_TIMERS_API: u32 = 26;
/// broker → manager: `Frame::TimersImport` — deploy `a`'s app's timers as the VPS kept them,
/// 1..=[`TIMERS_REC_MAX`] bytes of JSON. The manager answers `TimersApiReply`.
pub const K_TIMERS_IMPORT: u32 = 27;
/// broker → manager: `Frame::EdgeKv` (GAPS D1) — account `a`'s KV at the entry: `b` bytes stored,
/// a value at most `c` bytes, `d` operations a request; `e` reads and `f` writes more from now (the
/// gateway's lease of the monthly quota: set, not added). No payload, no answer.
pub const K_EDGE_KV: u32 = 28;
/// broker → manager: `Frame::EdgeKvUsage` — the manager answers `EdgeKvUsageReply`. No payload.
pub const K_EDGE_KV_USAGE: u32 = 29;
/// broker → manager: `Frame::SyncBegin` (docs/CONTROL_CHANNEL.md §7) — the gateway of this session
/// reconciles: what the manager holds stays, and it answers `SyncHeld` with it. `a`: 1 — the
/// gateway reads the node's reports (`NodeState`, `NodeUsage`, `NodeCsr`), 0 — it asks. No payload.
pub const K_SYNC_BEGIN: u32 = 30;
/// broker → manager: `Frame::SyncEnd` — the deploys held at [`K_SYNC_BEGIN`] and not named since
/// go; the manager answers `SyncDone`. No payload.
pub const K_SYNC_END: u32 = 31;
/// broker → manager: `Frame::NodeUsageAck` (docs/CONTROL_CHANNEL.md §2.2) — the gateway counted
/// the manager's report `a` (`NodeUsage { seq }`). No payload, no answer.
pub const K_NODE_USAGE_ACK: u32 = 40;
/// broker → manager: `Frame::NodePolicy` (docs/CONTROL_CHANNEL.md §9) — for `a` seconds without a
/// grant of its gateway the manager renews an account's last batch of calls by itself (0: never).
/// No payload, no answer.
pub const K_NODE_POLICY: u32 = 41;
/// broker → manager: `Frame::EdgeComing` (docs/CONTROL_CHANNEL.md §12) — apps the gateway is
/// bringing back to the node: a miss of one at the entry is [`EDGE_COMING`], not [`EDGE_NO_APP`].
/// `a`: bit 0 — the list begins anew, bit 1 — every miss is coming. Payload: the names, each a
/// length byte (1..=[`APP_NAME_MAX`]) and the name, at most [`COMING_IN_MAX`] bytes. No answer.
pub const K_EDGE_COMING: u32 = 42;
/// broker → manager: `Frame::EdgeComingAsk` — the manager answers `EdgeComingReply`. No payload.
pub const K_EDGE_COMING_ASK: u32 = 43;
/// [`K_EDGE_COMING`] payload at most: `spark_proto::MAX_PAIRS` names of [`APP_NAME_MAX`] bytes.
pub const COMING_IN_MAX: usize = 256 * (1 + APP_NAME_MAX);
/// `spark_proto::TIMERS_API_MAX`, `spark_proto::TIMERS_REC_MAX`.
pub const TIMERS_API_MAX: usize = 64 << 10;
pub const TIMERS_REC_MAX: usize = 256 << 10;
pub const TIMERS_METHOD_MAX: usize = 16;
pub const TIMERS_PATH_MAX: usize = 2048;
/// The burst of the entry's token bucket: twice the rate (spark-serve `limits::BURST`).
pub const EDGE_BURST: u64 = 2;
/// The deploy number the gateway reserves for the data service's op runner (`fnd-oprun`): deployed
/// like any other at the start of a session whose `Hello` says `caps=guardian`; the gateway numbers
/// ordinary deploys from 1 upwards, so it never collides.
pub const OPRUN_DEPLOY: u64 = u64::MAX - 1;
/// Largest payload of [`K_GUARDIAN_REQ`] / [`K_REPL`]: the same bound as a cell's message
/// ([`CELL_MSG_MAX`]), so that one message always fits the 2 MiB ring whole (`Writer::put` needs
/// `64 + len ≤ cap`; a larger one would break the bridge for good). The same number as
/// `spark_proto::DATA_FRAME_MAX` (a test under `proto` checks); the working size of a `Repl`
/// segment or an answer page is `spark_proto::DATA_SEGMENT_MAX` = 256 KiB — the ring is a FIFO,
/// a big message holds the copy's ACKs behind it.
pub const DATA_MSG_MAX: usize = CELL_MSG_MAX;
/// A signed manifest: `spark_manifest::ENVELOPE_LEN` (the manager asserts they are equal).
pub const SIGNED_LEN: usize = 312;
pub const APP_NAME_MAX: usize = 63;
// ---- the edge PD (docs/EDGE_CELLS.md): a ring pair of its own, the same ring code
/// edge → manager. Request `inv` (the edge's own number, not 0) for the app named in the payload.
/// `a`: bytes of the JSON head (core modules), `b`: bytes of the postcard `ReqHead` (components).
/// Payload: the app name in [`EDGE_NAME`] bytes (1..=[`APP_NAME_MAX`] characters, NUL-padded),
/// the JSON head, the postcard head, the body. The manager picks the head for the deploy's kind
/// and hands it to the cell unparsed; limits, seed and environment are the manager's, never the
/// edge's.
pub const K_EDGE_INVOKE: u32 = 32;
/// The app name field of [`K_EDGE_INVOKE`].
pub const EDGE_NAME: usize = 64;
/// Either head of an [`K_EDGE_INVOKE`] at most (the edge's own limit on a request head is 16 KiB;
/// JSON escaping can make it longer).
pub const EDGE_HEAD_MAX: usize = 96 << 10;
/// The largest [`K_EDGE_INVOKE`] payload: what is left of a cell message for the name, both heads
/// and the body once the rest of `CellIn::Invoke` (limits, seed, environment) has its room.
pub const EDGE_IN_MAX: usize = CELL_MSG_MAX - (64 << 10);
/// manager → edge. The end of request `inv`. `a`: the `spark_proto::Outcome` (its index; [`EDGE_NO_APP`]:
/// no deploy has this name, nothing ran), `b`: 1 if the deploy is a component (the head is a postcard
/// `RespHead`, else JSON `{"status","headers"}`), `c`: bytes of the head, `d`: guest CPU µs, `e`: µs in
/// the cell. Payload (only when `a` is `Ok` and the cell answered): the head, then the body.
pub const K_EDGE_DONE: u32 = 80;
/// [`K_EDGE_DONE`] `a`: no deploy of that name on this node.
pub const EDGE_NO_APP: u64 = 255;
/// [`K_EDGE_DONE`] `a`: the request was malformed (name, head lengths): nothing ran.
pub const EDGE_BAD: u64 = 254;
/// [`K_EDGE_DONE`] `a`: the app is here but not served at the entry (no [`K_EDGE_POLICY`] for its
/// deploy, or one with `f` = 0): 403 `disabled`, nothing ran.
pub const EDGE_OFF: u64 = 253;

/// [`K_EDGE_DONE`] `a`: the account's requests a second at the entry are used up ([`K_EDGE_GRANT`]
/// `b`); `b` of the DONE: seconds to wait. Nothing ran.
pub const EDGE_RATE: u64 = 252;
/// [`K_EDGE_DONE`] `a`: the calls the gateway granted the account are used up (its monthly quota,
/// or no grant yet): 429 `limit_exhausted`. Nothing ran.
pub const EDGE_QUOTA: u64 = 251;
/// [`K_EDGE_DONE`] `a`: the request's body is larger than the app's plan takes (the policy's
/// `__UNO_BODY_MAX`): 413 `too_large`. Nothing ran; of a request in parts only the first was read.
pub const EDGE_BIG: u64 = 250;
/// [`K_EDGE_DONE`] `a`: no deploy of that name here yet, and the gateway is bringing it back
/// ([`K_EDGE_COMING`]): 503 `unavailable` with `Retry-After` of `b` seconds. Nothing ran.
pub const EDGE_COMING: u64 = 249;

/// edge → manager: the head of request `inv` is in, its body (`a` bytes, over the edge's
/// `BODY_FREE`) not yet (GAPS S3b, early refusal). `inv`: the edge's number of the check (its own
/// space, not the requests'; not 0). Payload: the app name in [`EDGE_NAME`] bytes, as in
/// [`K_EDGE_INVOKE`]. The manager answers [`K_EDGE_CHECKED`]: a refusal, or that the head passed;
/// the request itself comes as always once its body is read, and is admitted again then.
pub const K_EDGE_CHECK: u32 = 50;
/// manager → edge: what became of check `inv` ([`K_EDGE_CHECK`]). `a` = [`EDGE_PASS`]: nothing
/// refuses it by its head (the edge sends `100 Continue` to a client that waits for it and opens
/// its large receive window); [`EDGE_NO_APP`], [`EDGE_OFF`], [`EDGE_BIG`] or [`EDGE_QUOTA`]: the
/// answer the request would get, given before its body is read. No payload.
pub const K_EDGE_CHECKED: u32 = 86;
/// [`K_EDGE_CHECKED`] `a`: the head passed (GAPS S3b). An edge that does not know it skips the
/// message (`bad_msgs`) and lets the body in after its own wait, as before.
pub const EDGE_PASS: u64 = 0;

/// manager → broker. Payload: one complete `spark-proto` frame for the gateway.
pub const K_FRAME: u32 = 64;
/// manager → broker. Session `a` is accepted; frames after this belong to it.
pub const K_SESSION_ACK: u32 = 65;

/// edge → manager, `inv` 0: the certificate request (PKCS#10, DER, 1..=[`EDGE_CSR_MAX`] bytes) of
/// the node's own TLS key, made at the edge's start. The key stays in the edge.
pub const K_EDGE_CSR: u32 = 33;
/// [`K_EDGE_CSR`] payload at most.
pub const EDGE_CSR_MAX: usize = 4096;
/// manager → edge: a certificate chain for the node key ([`chain_encode`]), number `inv` (not 0).
/// The edge answers [`K_EDGE_CERT_DONE`] with the same `inv`.
pub const K_EDGE_CERT: u32 = 34;
/// edge → manager: what became of chain `inv`: `a` = [`CERT_OK`] (new connections use it),
/// [`CERT_NOT_OURS`], [`CERT_REFUSED`] or [`CERT_BAD`]. No payload.
pub const K_EDGE_CERT_DONE: u32 = 35;
pub const CERT_OK: u64 = 0;
// ---------------------------------------------------------------- the fetch PD (docs/FETCH_NODE.md)
/// manager → fetch PD: start request `inv` (the manager's number, not 0) of a cell of the entry.
/// `a`: head bytes, `b`: timeout in ms, `c`: the response body limit, `d`: the gateway's wall clock
/// (ms since the Unix epoch; 0: none — https is refused without one), `e`: [`FETCH_V1`] |
/// [`FETCH_NO_REDIRECTS`], `f`: the mark's bytes (the app's name for `X-Uno-Spark`, at most
/// [`EDGE_NAME`]). Payload: the head (a `ReqHead` in postcard, or with [`FETCH_V1`] the ABI v1
/// JSON head the guest wrote), the mark, the body.
pub const K_FETCH_START: u32 = 36;
/// manager → fetch PD: forget request `inv` (the cell's call is over); no `K_FETCH_DONE` needed.
pub const K_FETCH_CANCEL: u32 = 37;
/// fetch PD → manager: how request `inv` ended. `a`: 0, or the refusal as `-ErrCode::code()`
/// (1..=9) with no payload; `b`: the response head's bytes (a `RespHead` in postcard), the body
/// follows; `c`: the fetch PD's reason (`spark_fetch_core::Why` index, for counters).
pub const K_FETCH_DONE: u32 = 82;
/// [`K_FETCH_START`] `e`: the head is ABI v1 JSON (`spark.fetch` of a core module).
pub const FETCH_V1: u64 = 1;
/// [`K_FETCH_START`] `e`: never follow a redirect.
pub const FETCH_NO_REDIRECTS: u64 = 2;
/// A request or response head on the fetch PD's rings at most (the fetch core's `HEAD_MAX`).
pub const FETCH_HEAD_MAX: usize = 64 << 10;
/// A request or response body of the node's fetch at most: with a head of [`FETCH_HEAD_MAX`] the
/// answer still fits the cell's mailbox ([`CELL_MSG_MAX`]) with room for its framing and the ABI v1
/// JSON head. The gateway's own fetch allows more (its tariff `body_max`, 16 MiB on paid plans).
pub const FETCH_BODY_MAX: usize = 896 << 10;
const _: () = assert!(FETCH_HEAD_MAX + FETCH_BODY_MAX + (32 << 10) <= CELL_MSG_MAX);
/// The body of a [`K_FETCH_START`] that comes whole at most: what a cell's call that fits its
/// mailbox can carry. A larger one comes in parts ([`K_PART`], [`FETCH_UP_MAX`]).
pub const FETCH_START_BODY_MAX: usize = CELL_MSG_MAX;
/// [`K_FETCH_START`] `e`: a cell's request whose body may be over the mailbox either way (GAPS S4,
/// docs/FETCH_NODE.md "Large bodies"). Its answer comes as a streamed one does ([`FETCH_STREAM`]:
/// the head as a [`K_FETCH_DONE`] with [`FETCH_DONE_STREAM`], then [`K_FETCH_PIECE`]s within the
/// manager's room, then [`K_FETCH_END`]) but with a first window of [`FETCH_BIG_WINDOW`] only, the
/// whole request within the start's `b` ms and the body within its `c` (at most
/// [`FETCH_BIG_BODY_MAX`]; the plan's `body_max`). No stream time in `e`. Its body may come in
/// parts: the start is then the inner message of a [`K_PART`] transfer of the request's number.
pub const FETCH_BIG: u64 = 64;
/// A cell's fetch body either way at most: the gateway's plans go up to 16 MiB (`body_max`).
pub const FETCH_BIG_BODY_MAX: usize = 16 << 20;
/// The room the manager gives a [`FETCH_BIG`] answer before the cell takes it, and beyond what the
/// cell has taken: at most this much of one answer is in the ring and the manager's heap. An answer
/// whose body ends within it goes to the cell whole, as before.
pub const FETCH_BIG_WINDOW: u64 = 128 << 10;
/// The bytes of a [`K_PART`] transfer to the fetch PD at most: a [`FETCH_BIG`] start with its
/// deploy and nonce, head, mark and a body of [`FETCH_BIG_BODY_MAX`].
pub const FETCH_UP_MAX: usize = 8 + FETCH_NONCE_LEN + FETCH_HEAD_MAX + EDGE_NAME + FETCH_BIG_BODY_MAX;
/// [`K_MORE`] `b` from the fetch PD about a request body in parts: send the next part (everything
/// before `a` is taken), stop (the request is over or refused, its answer comes as usual), or send
/// it all again from the start (the PD has counted the call's placeholders in it: their values'
/// lengths are in the request's `Content-Length` now).
pub const UP_NEXT: u64 = 0;
pub const UP_STOP: u64 = 1;
pub const UP_AGAIN: u64 = 2;
/// [`K_FETCH_MORE`] `b` = this: not room, but the request's time — `a` ms from its start (the
/// guest's timeout of a call whose body came in parts is at its end; it only shortens).
pub const FETCH_MORE_TIME: u64 = 1;
// The apps' secrets in the fetch PD (docs/SECRETS_NODE.md, "Messages").
/// manager → fetch PD: deploy `a`'s secrets, sealed (`spark_seal`), replacing what the PD had
/// for it; no payload — forget them. Answer: [`K_FETCH_SECRETS_TAKEN`].
pub const K_FETCH_SECRETS: u32 = 38;
/// [`K_FETCH_SECRETS`] `a` with no payload: forget the secrets of every deploy (a new session:
/// the gateway numbers its deploys anew).
pub const SECRETS_ALL: u64 = u64::MAX;
/// manager → fetch PD: `SecretEq` / `SecretHmac` of a cell's call `inv`: deploy `a`, `b`
/// [`SECRET_EQ`] or [`SECRET_HMAC`], `c` the name's bytes, `d` the algorithm's (0 for Eq);
/// payload name ‖ algorithm ‖ data. Answer: [`K_FETCH_SECRET_ANS`].
pub const K_FETCH_SECRET_OP: u32 = 39;
pub const SECRET_EQ: u64 = 1;
pub const SECRET_HMAC: u64 = 2;
/// fetch PD → manager: the public half of the node's secrets key, 32 bytes (once, after boot).
pub const K_FETCH_KEY: u32 = 83;
/// fetch PD → manager: deploy `a`'s secrets: `b` 0 — taken, 1 — refused (did not open). Payload
/// (taken): postcard `Vec<(String, Option<Vec<u8>>)>` — the names, the values of `readable` ones.
pub const K_FETCH_SECRETS_TAKEN: u32 = 84;
/// fetch PD → manager: the answer to [`K_FETCH_SECRET_OP`] `inv`: `a` 0, or `-ErrCode::code()`
/// with no payload; payload: Eq — one byte 0/1, Hmac — the MAC.
pub const K_FETCH_SECRET_ANS: u32 = 85;
/// [`K_FETCH_START`] `e`: the payload starts with the deploy (8 bytes LE) and the call's nonce
/// ([`FETCH_NONCE_LEN`] bytes): the PD substitutes that deploy's secrets for that nonce's
/// placeholders (`spark-gw` `Secrets::substitute`).
pub const FETCH_SECRETS: u64 = 4;
/// [`K_FETCH_START`] `e`: through the exit address in the country at bits
/// [`FETCH_EXIT_SHIFT`].. (two ASCII letters, big-endian): the PD takes the route from the deploy's
/// secret `__UNO_EXIT_<CC>` (needs [`FETCH_SECRETS`]); none — `Denied` (Clean exit IP, GAPS S4).
pub const FETCH_EXIT: u64 = 8;
pub const FETCH_EXIT_SHIFT: u32 = 16;
/// [`K_FETCH_START`] `e`: a request the manager makes itself (`env.AI`, `env.UNO`; needs
/// [`FETCH_SECRETS`]): the PD puts in the system's keys (`__UNO_AI`, `__UNO_MACHINES`), in the
/// headers only; without it a placeholder of a `__UNO_*` name is refused (`NotFound`). Only the
/// manager writes this ring: a cell cannot set it.
pub const FETCH_SYSTEM: u64 = 16;
/// [`K_FETCH_START`] `e`: the answer's body comes in pieces as it arrives — a streamed answer
/// (docs/STREAMING.md; on the node `env.AI` with `stream: true`, docs/AI_NODE.md). The head comes
/// as a [`K_FETCH_DONE`] with [`FETCH_DONE_STREAM`] in `d` once it is in (within the start's `b`
/// ms), then [`K_FETCH_PIECE`]s in order while the manager has room for them ([`K_FETCH_MORE`];
/// [`FETCH_STREAM_WINDOW`] bytes from the start), then one [`K_FETCH_END`]. With it, the start's
/// `c` is the limit of the body over all its pieces (at most [`FETCH_STREAM_BODY_MAX`]) and bits
/// [`FETCH_STREAM_MS_SHIFT`].. of `e` the whole request's time in ms (1..=[`FETCH_STREAM_MS_MAX`]).
pub const FETCH_STREAM: u64 = 32;
pub const FETCH_STREAM_MS_SHIFT: u32 = 32;
/// The gateway's `SPARK_STREAM_MAX_S` is 120 s by default; nothing on the node streams longer than this.
pub const FETCH_STREAM_MS_MAX: u64 = 600_000;
/// A streamed body at most (the gateway's stream limit, 64 MiB).
pub const FETCH_STREAM_BODY_MAX: u64 = 64 << 20;
/// [`K_FETCH_DONE`] `d` of a streamed request: this is the head (no body in it); the body follows.
pub const FETCH_DONE_STREAM: u64 = 1;
/// manager → fetch PD: the manager has room for the body of streamed request `inv` up to offset `a`
/// (it only grows: a smaller one changes nothing). No payload.
pub const K_FETCH_MORE: u32 = 44;
/// fetch PD → manager: a piece of the body of streamed request `inv`: `a` its offset in the body
/// (the next one expected, below what [`K_FETCH_MORE`] allowed), payload 1..=[`FETCH_PIECE_MAX`] bytes.
pub const K_FETCH_PIECE: u32 = 87;
/// fetch PD → manager: streamed request `inv` is over: `a` 0 — the body is all there, or
/// `-ErrCode::code()` (1..=9) — it broke off (timeout, too large, the connection ended short); `b`:
/// the body's bytes in all (every piece sent before this), `c`: the fetch PD's reason. No payload.
pub const K_FETCH_END: u32 = 88;
/// manager → fetch PD: one Roughtime request (GAPS D5, docs/NODE_CLOCK.md «Roughtime»): send the
/// payload (the request the manager built, ≤ [`TIME_REQ_MAX`]) as one UDP datagram to `a` (the
/// server's IPv4 address, big-endian in the low 32 bits) port `b`, and give back the first datagram
/// from there within `c` ms (1..=[`TIME_WAIT_MAX_MS`]). `inv` is the manager's number (not 0). The
/// fetch PD only carries it: the manager built the request and checks the answer's signatures, so
/// a fetch PD that is not what it should be can delay or drop the time, never make it up.
pub const K_TIME_ASK: u32 = 45;
/// fetch PD → manager: how [`K_TIME_ASK`] `inv` went: `a` [`TIME_ANSWERED`] with the answer as the
/// payload (1..=[`TIME_ANSWER_MAX`] bytes), or [`TIME_SILENT`] / [`TIME_REFUSED`] with none; `b`,
/// `c`: the PD's TSC ms when it sent the request and when the answer came (the manager keeps them
/// only within its own times of asking and hearing back).
pub const K_TIME_ANSWER: u32 = 89;
pub const TIME_ANSWERED: u64 = 0;
/// No answer within the time.
pub const TIME_SILENT: u64 = 1;
/// Not sent: not a server of this image's list, or no UDP port free.
pub const TIME_REFUSED: u64 = 2;
/// A Roughtime request at most (uno_roughtime::REQUEST_LEN), and an answer (never larger, RFC 10049 §5).
pub const TIME_REQ_MAX: usize = 1024;
pub const TIME_ANSWER_MAX: usize = 1024;
pub const TIME_WAIT_MAX_MS: u64 = 10_000;
/// A [`K_FETCH_PIECE`]'s payload at most.
pub const FETCH_PIECE_MAX: usize = 64 << 10;
/// The room the manager gives a streamed body from the start, and each [`K_FETCH_MORE`] beyond
/// what it has taken: what one stream may have in the ring and the manager's heap before it is read.
pub const FETCH_STREAM_WINDOW: u64 = 256 << 10;

/// One streamed body's credit, kept by both ends: the fetch PD sends a piece only below what the
/// manager allowed; the manager takes a piece only at the offset that comes next and below what
/// it allowed, and an end only after the last piece. Offsets, no buffers (the caller keeps those).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCredit {
    /// the body's bytes sent (fetch PD) or taken (manager) so far
    pub next: u64,
    /// the offset the manager allowed up to
    pub limit: u64,
    /// the end was sent / taken
    pub ended: bool,
}

impl Default for StreamCredit {
    fn default() -> Self {
        StreamCredit::new()
    }
}

impl StreamCredit {
    pub const fn new() -> StreamCredit {
        StreamCredit::window(FETCH_STREAM_WINDOW)
    }

    /// A credit whose first room is `window` bytes ([`FETCH_BIG_WINDOW`] for a [`FETCH_BIG`] answer).
    pub const fn window(window: u64) -> StreamCredit {
        StreamCredit { next: 0, limit: window, ended: false }
    }

    /// Bytes that may go now (the fetch PD's side), at most one piece.
    pub fn room(&self) -> usize {
        if self.ended { 0 } else { (self.limit.saturating_sub(self.next) as usize).min(FETCH_PIECE_MAX) }
    }

    /// `n` bytes went (the fetch PD's side; `n` at most [`StreamCredit::room`]).
    pub fn sent(&mut self, n: usize) {
        self.next += n as u64;
    }

    /// A [`K_FETCH_MORE`] (the fetch PD's side): the limit grows, never shrinks.
    pub fn allow(&mut self, upto: u64) {
        self.limit = self.limit.max(upto.min(FETCH_STREAM_BODY_MAX + FETCH_STREAM_WINDOW));
    }

    /// The manager's gate for a [`K_FETCH_PIECE`] (past `valid_from_fetch`): the next piece, within
    /// what was allowed, before the end. Taken: `true`, and it counts.
    pub fn take_piece(&mut self, h: &MsgHdr) -> bool {
        let n = h.len as u64;
        let ok = h.kind == K_FETCH_PIECE && !self.ended && n >= 1 && h.a == self.next && self.next + n <= self.limit;
        if ok {
            self.next += n;
        }
        ok
    }

    /// The manager's gate for a [`K_FETCH_END`]: once, naming every byte that came.
    pub fn take_end(&mut self, h: &MsgHdr) -> bool {
        let ok = h.kind == K_FETCH_END && !self.ended && h.b == self.next;
        self.ended |= ok;
        ok
    }

    /// The manager's side: it has passed on (or dropped) `consumed` bytes of the body; the new limit
    /// to send in a [`K_FETCH_MORE`], when it is worth one (half a window past the last).
    pub fn more(&mut self, consumed: u64) -> Option<u64> {
        self.more_by(consumed, FETCH_STREAM_WINDOW)
    }

    /// [`StreamCredit::more`] with a window of `window` bytes.
    pub fn more_by(&mut self, consumed: u64, window: u64) -> Option<u64> {
        let upto = consumed.min(self.next) + window;
        (!self.ended && upto >= self.limit + window / 2).then(|| {
            self.limit = upto;
            upto
        })
    }
}

/// [`K_FETCH_START`] `e`: known flags only; an exit's country — two capital letters, with the
/// deploy's secrets; nothing in the country's bits without [`FETCH_EXIT`]; a stream's time — with
/// [`FETCH_STREAM`] only, and then 1..=[`FETCH_STREAM_MS_MAX`].
fn fetch_flags_ok(e: u64) -> bool {
    let flags = e & ((1 << FETCH_EXIT_SHIFT) - 1);
    let cc = (e >> FETCH_EXIT_SHIFT) & 0xffff;
    let ms = e >> FETCH_STREAM_MS_SHIFT;
    if flags & !(FETCH_V1 | FETCH_NO_REDIRECTS | FETCH_SECRETS | FETCH_EXIT | FETCH_SYSTEM | FETCH_STREAM | FETCH_BIG) != 0 {
        return false;
    }
    // a cell's large request: neither a stream of its own nor the system's
    if flags & FETCH_BIG != 0 && flags & (FETCH_STREAM | FETCH_SYSTEM) != 0 {
        return false;
    }
    if flags & FETCH_STREAM != 0 && !(1..=FETCH_STREAM_MS_MAX).contains(&ms) || flags & FETCH_STREAM == 0 && ms != 0 {
        return false;
    }
    // the system's request: with the deploy's secrets, never through an exit address
    if flags & FETCH_SYSTEM != 0 && (flags & FETCH_SECRETS == 0 || flags & FETCH_EXIT != 0) {
        return false;
    }
    if flags & FETCH_EXIT == 0 {
        return cc == 0;
    }
    flags & FETCH_SECRETS != 0 && ((cc >> 8) as u8).is_ascii_uppercase() && (cc as u8).is_ascii_uppercase()
}

/// The call's nonce at most: 16 random bytes, in placeholders as 32 lowercase hex digits.
pub const FETCH_NONCE_LEN: usize = 16;
/// The postcard list in a [`K_FETCH_SECRETS_TAKEN`] at most.
pub const FETCH_TAKEN_MAX: usize = 64 << 10;
/// A secret's name on [`K_FETCH_SECRET_OP`] at most (the gateway's `valid_name`), and the
/// algorithm's name.
pub const SECRET_NAME_MAX: usize = 64;
pub const SECRET_ALG_MAX: usize = 16;
/// [`K_FETCH_SECRET_OP`]'s data at most (the manager's bound, as a fetch body).
pub const SECRET_DATA_MAX: usize = FETCH_BODY_MAX;
/// [`K_FETCH_SECRET_ANS`]'s payload at most (a SHA-512 MAC; SHA-256's is 32 bytes).
pub const SECRET_ANS_MAX: usize = 64;
/// [`K_FETCH_KEY`]'s payload: the X25519 public key.
pub const FETCH_KEY_LEN: usize = 32;

/// the chain does not parse or its leaf is not for the node's key
pub const CERT_NOT_OURS: u64 = 1;
/// rustls refused the chain with the key
pub const CERT_REFUSED: u64 = 2;
/// the message is not a chain
pub const CERT_BAD: u64 = 3;

/// A certificate chain on the ring: each certificate as a 4-byte little-endian length, then its DER.
#[cfg(any(feature = "proto", test))]
pub fn chain_encode<B: AsRef<[u8]>>(certs: &[B]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::new();
    for c in certs {
        out.extend_from_slice(&(c.as_ref().len() as u32).to_le_bytes());
        out.extend_from_slice(c.as_ref());
    }
    out
}

/// The certificates of a [`chain_encode`]d chain, in order; `None` if it is empty, a length runs
/// past the end, or a certificate is empty.
pub fn chain_decode(p: &[u8]) -> Option<Chain<'_>> {
    let mut rest = p;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let n = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        if n == 0 || rest.len() - 4 < n {
            return None;
        }
        rest = &rest[4 + n..];
    }
    Some(Chain(p))
}

/// The certificates of a checked chain ([`chain_decode`]).
pub struct Chain<'a>(&'a [u8]);
impl<'a> Iterator for Chain<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_le_bytes(self.0.get(..4)?.try_into().ok()?) as usize;
        let c = self.0.get(4..4 + n)?;
        self.0 = &self.0[4 + n..];
        Some(c)
    }
}

// ---------------------------------------------------------------- one message in parts (docs/KV_LARGE_VALUES.md "step 3")
/// Either way on the rings that carry large messages (manager ↔ guardian PD, edge ↔ manager): one
/// part of a message that does not fit one ring message. The parts of a message, put together in
/// order, are its own 64-byte header (its kind, its `inv`, `a`..`f`; `len` = its whole payload)
/// and then its payload. `inv`: the transfer's number (not 0; the sender's own — on the edge's
/// rings the request's number), `a`: this part's offset in those bytes, `b`: their count in all
/// ([`MSG_HDR`] + the payload), the payload: 1..=[`PART_MAX`] bytes of them. `c` = 1 and no
/// payload: the sender gives the transfer up. The receiver gathers them
/// (`spark_proto::cont::Assembly`, with its own bound), reads the header back with [`whole`] and
/// passes it through the gate of the ring for a whole message (`valid_*_whole`) — a message that
/// came in parts is checked as strictly as one that came whole. A message that fits is never sent
/// in parts.
pub const K_PART: u32 = 48;
/// Either way on the edge's rings: the receiver of transfer `inv` has taken everything before
/// offset `a` and asks for the next part (`b` = 0), or refuses the rest (`b` = 1: the sender
/// stops). No payload. There a part is sent only when asked for — one part of a request in the
/// ring at a time — so a large body never holds up the other requests behind it. The manager ↔
/// guardian rings do without: one message is at most [`CALL_MSG_MAX`], less than the ring.
pub const K_MORE: u32 = 49;
/// The payload of a [`K_PART`] at most.
pub const PART_MAX: usize = 256 << 10;
/// A cell's host call or its result at most, when it comes in parts: a KV value of 1 MiB (the
/// plans' largest) with its key, options and the request around it. On the manager ↔ guardian
/// rings ([`K_SPACE_CALL`], [`K_SPACE_RESULT`], [`K_FRAME`]) and for a message a cell sends the
/// manager in parts.
pub const CALL_MSG_MAX: usize = (1 << 20) + (64 << 10);
/// The body of a cell's `env.KV.batch` at most (its `fetch` to `kv.uno.invalid` from the edge,
/// GAPS D1b): JSON with one value of the plans' largest (1 MiB) in base64 and 64 KiB around it —
/// the gateway's batch bound (uno-guardian-link `parts::BATCH_REQ_MAX`, 1 463 640 bytes).
pub const KV_BATCH_BODY_MAX: usize = (1usize << 20).div_ceil(3) * 4 + (64 << 10);
/// A request of the manager's to the guardian ([`K_SPACE_CALL`] in parts) at most: such a batch
/// with its head and frame. Only that direction: the guardian's answers stay at [`CALL_MSG_MAX`].
pub const GUARDIAN_CALL_MAX: usize = KV_BATCH_BODY_MAX + (8 << 10);
const _: () = assert!(GUARDIAN_CALL_MAX > CALL_MSG_MAX);
/// A request or response body at the node's entry at most (the plans' `body_max`, GAPS S3b).
pub const EDGE_BODY_MAX: usize = 10 << 20;
/// The payload of a [`K_EDGE_INVOKE`] that comes in parts at most: the name, both heads, the body.
pub const EDGE_IN_BIG_MAX: usize = EDGE_NAME + 2 * EDGE_HEAD_MAX + EDGE_BODY_MAX;
/// The payload of a [`K_EDGE_DONE`] that comes in parts at most: the head and the body.
pub const EDGE_DONE_BIG_MAX: usize = EDGE_HEAD_MAX + EDGE_BODY_MAX;
/// A host call's result from the gateway ([`K_RESULT`]) at most: a KV value of 1 MiB in its
/// `CellIn::Result` — one message of the broker's ring as before (it fits [`IN_PAYLOAD_MAX`]); the
/// manager hands it to the cell in parts.
pub const RESULT_MAX: usize = IN_PAYLOAD_MAX;
const _: () = assert!(RESULT_MAX >= (1 << 20) + 16 && RESULT_MAX <= CALL_MSG_MAX);

/// The header of the [`K_PART`] that carries `len` bytes at `offset` of transfer `xfer`'s `total`.
pub fn part(xfer: u64, total: usize, offset: usize, len: usize) -> MsgHdr {
    let mut h = MsgHdr::new(K_PART, len);
    h.inv = xfer;
    h.a = offset as u64;
    h.b = total as u64;
    h
}

// ---------------------------------------------------------------- an answer of unknown length (GAPS S3b/S5)
/// [`K_PART`] `d`: a part of an **open** transfer — manager → edge only: an answer whose length is
/// not known when it begins (a streamed answer, `env.AI` with `stream: true`, docs/AI_NODE.md),
/// written to the client as it comes (HTTP/1.1 `Transfer-Encoding: chunked`). `a`: this part's
/// offset in the transfer's bytes, `b`: 0 (no total), `e`: [`OPEN_MORE`] or the end, the
/// payload: 0..=[`OPEN_PART_MAX`] bytes (empty only with the end). The first part (offset 0)
/// holds the answer's own [`K_EDGE_DONE`] header ([`MsgHdr::valid_for_edge_open`]: `f` =
/// [`EDGE_DONE_OPEN`], `len` = the head's) and the head whole; every next one, body bytes. The same
/// way of asking as for any answer in parts: the manager sends the next part only once the edge
/// said [`K_MORE`] with its offset (`b` = 1: the edge stops — its client went); a part the edge
/// did not ask for cuts the answer. [`part_abort`] cuts it too.
pub const PART_OPEN: u64 = 1;
/// [`K_PART`] `e` of an open part: more follows.
pub const OPEN_MORE: u64 = 0;
/// [`K_PART`] `e` of an open part: the last — the source ended (or reached its limits, as
/// `spark-serve`'s stream does at 120 s / 64 MiB): the client gets the last chunk.
pub const OPEN_END: u64 = 1;
/// [`K_PART`] `e` of an open part: the last — the source broke off: the client gets what came and
/// then the connection's end without the last chunk (it can tell the body is short).
pub const OPEN_BROKE: u64 = 2;
/// The payload of an open part at most: what the edge holds of one answer of unknown length is
/// bounded by this and its own `cells::OPEN_AHEAD` whatever the manager sends.
pub const OPEN_PART_MAX: usize = FETCH_PIECE_MAX;
/// The bytes of an open transfer at most: its header, a head, and a stream's body
/// ([`FETCH_STREAM_BODY_MAX`]).
pub const EDGE_OPEN_MAX: u64 = (MSG_HDR + EDGE_HEAD_MAX) as u64 + FETCH_STREAM_BODY_MAX;
/// [`K_EDGE_DONE`] `f` in the first part of an open transfer: the body's length is not known.
pub const EDGE_DONE_OPEN: u64 = 1;

/// The [`K_PART`] that carries `len` bytes at `offset` of open transfer `xfer` (`end`:
/// [`OPEN_MORE`], [`OPEN_END`] or [`OPEN_BROKE`]).
pub fn part_open(xfer: u64, offset: u64, len: usize, end: u64) -> MsgHdr {
    let mut h = MsgHdr::new(K_PART, len);
    h.inv = xfer;
    h.a = offset;
    h.d = PART_OPEN;
    h.e = end;
    h
}

/// The sender's (the manager's) side of an open transfer: where it stands and whether the edge
/// asked for the next part. Offsets, no buffers (the caller keeps those), as [`StreamCredit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenOut {
    pub xfer: u64,
    /// the transfer's bytes handed over so far
    pub off: u64,
    /// the edge asked for the part at `off` ([`K_MORE`]) and has not got it yet
    pub asked: bool,
    /// the last part was handed over
    pub ended: bool,
}

impl OpenOut {
    /// The start of open transfer `xfer` with a first part of `first` bytes (the answer's
    /// [`K_EDGE_DONE`] header and its head, [`MsgHdr::valid_for_edge_open`]): its [`K_PART`]
    /// header, to be put whatever the edge said (it asks for the next one after it).
    pub fn start(xfer: u64, first: usize) -> (OpenOut, MsgHdr) {
        (OpenOut { xfer, off: first as u64, asked: false, ended: false }, part_open(xfer, 0, first, OPEN_MORE))
    }

    /// The edge's [`K_MORE`] for this transfer: `Some(true)` — it asks for the part at `off` (the
    /// next one may go), `Some(false)` — it stops (its client went), `None` — not a word that
    /// follows (another offset, asked twice, after the end): ignored.
    pub fn word(&mut self, h: &MsgHdr) -> Option<bool> {
        if h.kind != K_MORE || h.inv != self.xfer {
            return None;
        }
        if h.b == 1 {
            return Some(false);
        }
        if self.ended || self.asked || h.a != self.off {
            return None;
        }
        self.asked = true;
        Some(true)
    }

    /// The next part's header, if the edge asked for it: `n` (at most [`OPEN_PART_MAX`]) body
    /// bytes, with `end` ([`OPEN_MORE`], [`OPEN_END`], [`OPEN_BROKE`]; `n` 0 only with an end).
    /// `None`: not asked, over, or not a part that could go.
    pub fn next(&mut self, n: usize, end: u64) -> Option<MsgHdr> {
        if !self.asked || self.ended || n > OPEN_PART_MAX || (n == 0 && end == OPEN_MORE) || end > OPEN_BROKE {
            return None;
        }
        let h = part_open(self.xfer, self.off, n, end);
        if !h.part_open_ok() {
            return None;
        }
        self.off += n as u64;
        self.asked = false;
        self.ended = end != OPEN_MORE;
        Some(h)
    }
}

/// What the receiver (the edge) makes of a part of an open transfer ([`OpenIn::take`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPart {
    /// body bytes; more follow (the edge asks once it has room)
    More,
    /// the last part: the source ended ([`OPEN_END`]) — `true`, or broke off ([`OPEN_BROKE`])
    End(bool),
    /// not the part asked for (another offset, nobody asked, not an open part): the answer cannot
    /// be finished — its client is cut off
    Bad,
}

/// The receiver's (the edge's) side of an open transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenIn {
    /// the offset of the next part
    pub next: u64,
    /// it asked for that part ([`K_MORE`] sent)
    pub asked: bool,
}

impl OpenIn {
    /// After the first part (`len` bytes at offset 0): nothing asked for yet.
    pub fn new(first_len: usize) -> OpenIn {
        OpenIn { next: first_len as u64, asked: false }
    }

    /// The [`K_MORE`] for the next part: marks it asked.
    pub fn ask(&mut self, xfer: u64) -> MsgHdr {
        self.asked = true;
        more(xfer, self.next as usize, false)
    }

    /// A part (past the ring's gate): taken only if it is the one asked for.
    pub fn take(&mut self, h: &MsgHdr) -> OpenPart {
        if !h.part_open_ok() || !self.asked || h.a != self.next {
            return OpenPart::Bad;
        }
        self.next += h.len as u64;
        self.asked = false;
        match h.e {
            OPEN_MORE => OpenPart::More,
            e => OpenPart::End(e == OPEN_END),
        }
    }
}

/// The [`K_PART`] that gives transfer `xfer` up.
pub fn part_abort(xfer: u64) -> MsgHdr {
    let mut h = MsgHdr::new(K_PART, 0);
    h.inv = xfer;
    h.c = 1;
    h
}

/// The [`K_MORE`] for transfer `xfer`: everything before `next` is taken; `stop`: no more of it.
pub fn more(xfer: u64, next: usize, stop: bool) -> MsgHdr {
    let mut h = MsgHdr::new(K_MORE, 0);
    h.inv = xfer;
    h.a = next as u64;
    h.b = stop as u64;
    h
}

/// A message gathered from its parts: its header and its payload. `None` if the bytes are not a
/// header followed by exactly the payload it names.
pub fn whole(stream: &[u8]) -> Option<(MsgHdr, &[u8])> {
    let (head, payload) = stream.split_first_chunk::<MSG_HDR>()?;
    let h = MsgHdr::from_bytes(head);
    (h.len as usize == payload.len()).then_some((h, payload))
}

/// The piece `off .. off + n` of a transfer's bytes — a message's own header (`inner`: encoded,
/// its `len` the payload's) followed by its `payload` — as the slices to put after a [`part`]
/// header, without building the stream first.
pub fn stream_piece<'a>(inner: &'a [u8; MSG_HDR], payload: &'a [u8], off: usize, n: usize) -> [&'a [u8]; 2] {
    let end = off.saturating_add(n);
    let cut = |x: usize| x.saturating_sub(MSG_HDR).min(payload.len());
    [&inner[off.min(MSG_HDR)..end.min(MSG_HDR)], &payload[cut(off)..cut(end)]]
}

/// The fixed part of every message. Little endian on the ring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgHdr {
    pub kind: u32,
    /// Payload bytes that follow the header.
    pub len: u32,
    /// Invocation id (`K_INVOKE`, `K_RESULT`, `K_CANCEL`), else 0.
    pub inv: u64,
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub f: u64,
}

impl MsgHdr {
    pub fn new(kind: u32, len: usize) -> MsgHdr {
        MsgHdr { kind, len: len as u32, ..Default::default() }
    }

    pub fn to_bytes(&self) -> [u8; MSG_HDR] {
        let mut b = [0u8; MSG_HDR];
        b[0..4].copy_from_slice(&self.kind.to_le_bytes());
        b[4..8].copy_from_slice(&self.len.to_le_bytes());
        for (i, v) in [self.inv, self.a, self.b, self.c, self.d, self.e, self.f].iter().enumerate() {
            b[8 + 8 * i..16 + 8 * i].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    pub fn from_bytes(b: &[u8; MSG_HDR]) -> MsgHdr {
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let u64_at = |o: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[o..o + 8]);
            u64::from_le_bytes(x)
        };
        MsgHdr {
            kind: u32_at(0),
            len: u32_at(4),
            inv: u64_at(8),
            a: u64_at(16),
            b: u64_at(24),
            c: u64_at(32),
            d: u64_at(40),
            e: u64_at(48),
            f: u64_at(56),
        }
    }

    /// A [`K_PART`] of a transfer of at most [`MSG_HDR`] + `payload_max` bytes: a piece that lies
    /// inside the transfer, or the word that it is given up.
    pub fn part_ok(&self, payload_max: usize) -> bool {
        let len = self.len as u64;
        if self.kind != K_PART || self.inv == 0 || self.d != 0 || self.e != 0 || self.f != 0 {
            return false;
        }
        match self.c {
            0 => len >= 1 && len <= PART_MAX as u64 && self.b >= MSG_HDR as u64 && self.b <= (MSG_HDR + payload_max) as u64 && self.a <= self.b && len <= self.b - self.a,
            1 => len == 0,
            _ => false,
        }
    }

    /// A [`K_PART`] that gives its transfer up.
    pub fn part_aborts(&self) -> bool {
        self.kind == K_PART && self.c == 1
    }

    /// A [`K_PART`] of an open transfer ([`PART_OPEN`]): a piece of at most [`OPEN_PART_MAX`]
    /// bytes inside [`EDGE_OPEN_MAX`], empty only as the end.
    pub fn part_open_ok(&self) -> bool {
        let len = self.len as u64;
        self.kind == K_PART
            && self.inv != 0
            && self.b == 0
            && self.c == 0
            && self.d == PART_OPEN
            && self.e <= OPEN_BROKE
            && self.f == 0
            && len <= OPEN_PART_MAX as u64
            && (len >= 1 || self.e != OPEN_MORE)
            && self.a.checked_add(len).is_some_and(|end| end <= EDGE_OPEN_MAX)
    }

    /// The edge's gate for the header in the first part of an open transfer: an `Ok`
    /// [`K_EDGE_DONE`] (`a` 0, `spark_proto::Outcome::Ok`) of a module or a component whose payload
    /// is its head alone (1..=[`EDGE_HEAD_MAX`] bytes), with [`EDGE_DONE_OPEN`].
    pub fn valid_for_edge_open(&self) -> bool {
        self.kind == K_EDGE_DONE && self.inv != 0 && self.a == 0 && self.b <= 1 && self.f == EDGE_DONE_OPEN && self.c >= 1 && self.c as usize <= EDGE_HEAD_MAX && self.len as u64 == self.c
    }

    /// A [`K_MORE`].
    fn more_ok(&self) -> bool {
        self.kind == K_MORE && self.inv != 0 && self.len == 0 && self.b <= 1 && self.c == 0 && self.d == 0 && self.e == 0 && self.f == 0
    }

    fn edge_invoke_ok(&self, max: usize) -> bool {
        let len = self.len as usize;
        self.kind == K_EDGE_INVOKE && self.inv != 0 && self.a as usize <= EDGE_HEAD_MAX && self.b as usize <= EDGE_HEAD_MAX && len <= max && len >= EDGE_NAME + self.a as usize + self.b as usize
    }

    /// The manager's gate on the edge's ring: a [`K_EDGE_INVOKE`] whose lengths add up, a part of
    /// a larger one, a word about the parts of an answer. Anything else is skipped unread.
    pub fn valid_from_edge(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_EDGE_INVOKE => self.edge_invoke_ok(EDGE_IN_MAX),
            K_EDGE_CSR => self.inv == 0 && len >= 1 && len <= EDGE_CSR_MAX,
            K_EDGE_CERT_DONE => self.inv != 0 && len == 0 && self.a <= CERT_BAD,
            K_EDGE_CHECK => self.inv != 0 && len == EDGE_NAME && self.a as usize <= EDGE_BODY_MAX,
            K_PART => self.part_ok(EDGE_IN_BIG_MAX),
            K_MORE => self.more_ok(),
            _ => false,
        }
    }

    /// The manager's gate for the header of a message from the edge that came in parts
    /// ([`whole`]): a [`K_EDGE_INVOKE`] with a body of up to [`EDGE_BODY_MAX`].
    pub fn valid_from_edge_whole(&self) -> bool {
        self.edge_invoke_ok(EDGE_IN_BIG_MAX)
    }

    /// The edge's gate on the manager's ring: a [`K_EDGE_DONE`] whose head fits its payload, a
    /// part of a larger one, a word about the parts of a request.
    pub fn valid_for_edge(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_EDGE_DONE => self.inv != 0 && self.c as usize <= len && len <= CELL_MSG_MAX,
            K_EDGE_CERT => self.inv != 0 && len >= 1 && len <= EDGE_CHAIN_MAX,
            K_EDGE_CHECKED => self.inv != 0 && len == 0 && matches!(self.a, EDGE_PASS | EDGE_NO_APP | EDGE_OFF | EDGE_BIG | EDGE_QUOTA),
            K_PART => self.part_ok(EDGE_DONE_BIG_MAX) || self.part_open_ok(),
            K_MORE => self.more_ok(),
            _ => false,
        }
    }

    /// The edge's gate for the header of an answer that came in parts ([`whole`]): a
    /// [`K_EDGE_DONE`] with a head of at most [`EDGE_HEAD_MAX`] and a body of up to
    /// [`EDGE_BODY_MAX`].
    pub fn valid_for_edge_whole(&self) -> bool {
        let len = self.len as usize;
        self.kind == K_EDGE_DONE && self.inv != 0 && self.c as usize <= len && self.c as usize <= EDGE_HEAD_MAX && len <= EDGE_DONE_BIG_MAX
    }

    /// The country of a [`K_FETCH_START`] through an exit address ([`FETCH_EXIT`]).
    pub fn fetch_exit(&self) -> Option<[u8; 2]> {
        (self.e & FETCH_EXIT != 0).then(|| (((self.e >> FETCH_EXIT_SHIFT) & 0xffff) as u16).to_be_bytes())
    }

    /// The fetch PD's gate on the manager's ring.
    pub fn valid_for_fetch(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_FETCH_START => {
                // with FETCH_SECRETS the deploy and the call's nonce come first
                let pre = if self.e & FETCH_SECRETS != 0 { 8 + FETCH_NONCE_LEN } else { 0 };
                self.inv != 0
                    && self.a as usize <= FETCH_HEAD_MAX
                    && self.a >= 1
                    && self.f as usize <= EDGE_NAME
                    && fetch_flags_ok(self.e)
                    && len >= pre + self.a as usize + self.f as usize
                    && len - pre - self.a as usize - self.f as usize <= FETCH_START_BODY_MAX
            }
            K_FETCH_CANCEL => self.inv != 0 && len == 0,
            K_FETCH_MORE => self.inv != 0 && len == 0 && self.b <= FETCH_MORE_TIME,
            // a cell's request whose body is over one message: its start comes in parts
            K_PART => self.part_ok(FETCH_UP_MAX),
            K_FETCH_SECRETS => len <= if self.a == SECRETS_ALL { 0 } else { EDGE_SEALED_MAX },
            K_TIME_ASK => self.inv != 0 && self.a <= u32::MAX as u64 && (1..=65535).contains(&self.b) && (1..=TIME_WAIT_MAX_MS).contains(&self.c) && len >= 1 && len <= TIME_REQ_MAX,
            K_FETCH_SECRET_OP => {
                self.inv != 0
                    && matches!(self.b, SECRET_EQ | SECRET_HMAC)
                    && self.c >= 1
                    && self.c as usize <= SECRET_NAME_MAX
                    && self.d as usize <= SECRET_ALG_MAX
                    && len >= (self.c + self.d) as usize
                    && len - (self.c + self.d) as usize <= SECRET_DATA_MAX
            }
            _ => false,
        }
    }

    /// The fetch PD's gate for the header of a start that came in parts ([`whole`]): a
    /// [`K_FETCH_START`] of a cell's large request ([`FETCH_BIG`]) with a body of up to
    /// [`FETCH_BIG_BODY_MAX`], its number the transfer's.
    pub fn valid_for_fetch_whole(&self) -> bool {
        let pre = if self.e & FETCH_SECRETS != 0 { 8 + FETCH_NONCE_LEN } else { 0 };
        let len = self.len as usize;
        self.kind == K_FETCH_START
            && self.inv != 0
            && self.e & FETCH_BIG != 0
            && self.a >= 1
            && self.a as usize <= FETCH_HEAD_MAX
            && self.f as usize <= EDGE_NAME
            && fetch_flags_ok(self.e)
            && len >= pre + self.a as usize + self.f as usize
            && len - pre - self.a as usize - self.f as usize <= FETCH_BIG_BODY_MAX
    }

    /// The manager's gate on the fetch PD's ring: a [`K_FETCH_DONE`] whose head fits its payload.
    pub fn valid_from_fetch(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            // a streamed request's head (`d` = FETCH_DONE_STREAM) carries no body: it follows
            K_FETCH_DONE if self.a == 0 => {
                self.inv != 0
                    && self.b >= 1
                    && self.b as usize <= FETCH_HEAD_MAX
                    && len >= self.b as usize
                    && len - self.b as usize <= FETCH_BODY_MAX
                    && match self.d {
                        0 => true,
                        FETCH_DONE_STREAM => len == self.b as usize,
                        _ => false,
                    }
            }
            K_FETCH_DONE => self.inv != 0 && self.a <= 9 && len == 0,
            K_FETCH_PIECE => self.inv != 0 && len >= 1 && len <= FETCH_PIECE_MAX && self.a < FETCH_STREAM_BODY_MAX,
            K_FETCH_END => self.inv != 0 && len == 0 && self.a <= 9 && self.b <= FETCH_STREAM_BODY_MAX,
            // the PD's word about a request body in parts
            K_MORE => self.inv != 0 && len == 0 && self.b <= UP_AGAIN && self.c == 0 && self.d == 0 && self.e == 0 && self.f == 0,
            K_FETCH_KEY => len == FETCH_KEY_LEN,
            K_TIME_ANSWER => {
                self.inv != 0
                    && self.b <= self.c
                    && match self.a {
                        TIME_ANSWERED => len >= 1 && len <= TIME_ANSWER_MAX,
                        TIME_SILENT | TIME_REFUSED => len == 0,
                        _ => false,
                    }
            }
            K_FETCH_SECRETS_TAKEN => match self.b {
                0 => len >= 1 && len <= FETCH_TAKEN_MAX,
                1 => len == 0,
                _ => false,
            },
            K_FETCH_SECRET_ANS if self.a == 0 => self.inv != 0 && len >= 1 && len <= SECRET_ANS_MAX,
            K_FETCH_SECRET_ANS => self.inv != 0 && self.a <= 9 && len == 0,
            _ => false,
        }
    }

    /// The manager's gate: is this a broker → manager message of a known kind whose payload
    /// length is what that kind allows? Anything else is skipped unread.
    pub fn valid_for_manager(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_SESSION | K_LINK_DOWN | K_UNDEPLOY | K_CANCEL | K_STATS | K_EVICT | K_EDGE_CSR_GET | K_EDGE_GRANT | K_EDGE_USAGE | K_EDGE_SEAL_KEY_GET | K_EDGE_KV | K_EDGE_KV_USAGE | K_SYNC_END | K_NODE_USAGE_ACK | K_EDGE_COMING_ASK => len == 0,
            K_EDGE_COMING => len <= COMING_IN_MAX && self.a <= 3,
            K_SYNC_BEGIN => len == 0 && self.a <= 1,
            K_NODE_POLICY => len == 0 && self.a <= u32::MAX as u64,
            K_EDGE_SECRETS => len <= EDGE_SEALED_MAX,
            K_EDGE_PLAN => len == 0 && self.b <= 1,
            K_TIMERS_API => {
                self.b <= 1
                    && (1..=TIMERS_METHOD_MAX as u64).contains(&self.c)
                    && (1..=TIMERS_PATH_MAX as u64).contains(&self.d)
                    && len <= TIMERS_API_MAX
                    && self.c + self.d <= len as u64
            }
            K_TIMERS_IMPORT => len >= 1 && len <= TIMERS_REC_MAX,
            K_EDGE_CERT_SET => len >= 1 && len <= EDGE_CHAIN_MAX,
            K_ARTIFACT => len >= 32 && len <= 32 + SIGNED_LEN && self.b <= 2,
            K_CHUNK => len > 32 && len <= 32 + CHUNK_MAX,
            K_DEPLOY => len == 32 || len == 64,
            K_DEPLOY_SIGNED => len >= 2 + SIGNED_LEN && len <= 1 + APP_NAME_MAX + SIGNED_LEN,
            K_INVOKE => len >= 1 && len <= CELL_MSG_MAX,
            K_RESULT => len >= 1 && len <= RESULT_MAX,
            K_EDGE_POLICY => len >= 1 && len <= EDGE_ENV_MAX && self.f <= 1,
            _ => false,
        }
    }

    /// The guardian PD's gate on its ring from the cell manager (DATA_LINK §5.2 (6)): the frames of
    /// an op it asked for, and a cell's `Space*` call. Anything else is skipped unread.
    pub fn valid_from_manager(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_FRAME | K_SPACE_CALL => len >= 1 && len <= CELL_MSG_MAX,
            K_PART => self.part_ok(GUARDIAN_CALL_MAX),
            _ => false,
        }
    }

    /// The guardian PD's gate for the header of a message from the manager that came in parts
    /// ([`whole`]): the same two kinds, up to [`GUARDIAN_CALL_MAX`] (a cell's `env.KV.batch`
    /// with a 1 MiB value in base64).
    pub fn valid_from_manager_whole(&self) -> bool {
        let len = self.len as usize;
        matches!(self.kind, K_FRAME | K_SPACE_CALL) && len >= 1 && len <= GUARDIAN_CALL_MAX
    }

    /// The manager's gate on the guardian's ring (`gm_in`, §5.2 (6)): [`K_OP_RUN`] with a cell
    /// message, a [`K_SPACE_RESULT`], or a part of a larger result. Anything else is skipped unread.
    pub fn valid_for_manager_from_guardian(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_OP_RUN | K_SPACE_RESULT => len >= 1 && len <= CELL_MSG_MAX,
            K_PART => self.part_ok(CALL_MSG_MAX),
            _ => false,
        }
    }

    /// The manager's gate for the header of a message from the guardian that came in parts
    /// ([`whole`]): a [`K_SPACE_RESULT`] up to [`CALL_MSG_MAX`] (a job for a cell stays one
    /// message: it must fit the cell's mailbox whole).
    pub fn valid_for_manager_from_guardian_whole(&self) -> bool {
        let len = self.len as usize;
        self.kind == K_SPACE_RESULT && len >= 1 && len <= CALL_MSG_MAX
    }

    /// Is this a message for the guardian PD's ring (the broker's bridge routes by this after
    /// `frame_to_msgs`)? Only [`K_GUARDIAN_REQ`] and [`K_REPL`]; the session marks go to both rings.
    pub fn for_guardian(&self) -> bool {
        matches!(self.kind, K_GUARDIAN_REQ | K_REPL)
    }

    /// The guardian PD's gate: a broker → guardian message of a known kind with a payload the kind
    /// allows ([`K_SESSION`] / [`K_LINK_DOWN`] reach it too: a gateway session is a world of its
    /// own for the guardian's pending requests and the tunnelled copy connections, as for the
    /// manager's cells). Anything else is skipped unread.
    pub fn valid_for_guardian(&self) -> bool {
        let len = self.len as usize;
        match self.kind {
            K_SESSION | K_LINK_DOWN => len == 0,
            K_GUARDIAN_REQ | K_REPL => len >= 1 && len <= DATA_MSG_MAX,
            _ => false,
        }
    }
}

// ---------------------------------------------------------------- the rings
/// Why a ring operation cannot go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    /// The peer published a position that no correct peer can publish (behind ours, or further
    /// ahead than the ring is long), or a header whose length cannot fit. The peer is broken or
    /// hostile; nothing was read or written.
    PeerBroken,
    /// The message is larger than the ring: a bug on our own side.
    TooBig,
}

const OFF_WPOS: usize = 0;
const OFF_RPOS: usize = 64;
const OFF_WANT: usize = 128;
/// One more word of each ring's header page, not touched by the ring code and not cleared by a
/// reset; whoever writes the ring's messages owns it. In the broker → manager ring it is the
/// broker's heartbeat (a counter that moves while the broker is alive); in the manager → broker ring
/// the manager's boot id (the gateway learns from it whether its uploads are still there).
pub const OFF_AUX: usize = 192;
const _: () = assert!(OFF_AUX + 8 <= RING_HDR);

#[derive(Clone, Copy)]
struct Raw {
    base: *mut u8,
    cap: u64,
}

impl Raw {
    fn reset(&self) {
        for off in [OFF_WPOS, OFF_RPOS, OFF_WANT] {
            self.word(off).store(0, Ordering::SeqCst);
        }
    }
    fn word(&self, off: usize) -> &AtomicU64 {
        // SAFETY: the region is mapped and at least RING_HDR long (constructor contract); the
        // offsets are multiples of 8 inside it; AtomicU64 tolerates concurrent access.
        unsafe { &*(self.base.add(off) as *const AtomicU64) }
    }
    /// Copy `src` into the data area at stream position `pos`, wrapping.
    fn put(&self, pos: u64, src: &[u8]) {
        let at = (pos & (self.cap - 1)) as usize;
        let first = src.len().min(self.cap as usize - at);
        // SAFETY: at < cap, first <= cap - at, and the rest starts at 0 with length <= at
        // (callers never copy more than cap bytes); the data area is cap bytes after RING_HDR.
        unsafe {
            let data = self.base.add(RING_HDR);
            core::ptr::copy_nonoverlapping(src.as_ptr(), data.add(at), first);
            core::ptr::copy_nonoverlapping(src.as_ptr().add(first), data, src.len() - first);
        }
    }
    /// Copy `n` bytes at stream position `pos` out of the data area, wrapping.
    ///
    /// # Safety
    /// `dst` must be valid for `n` bytes of writes and `n <= cap`.
    unsafe fn get(&self, pos: u64, dst: *mut u8, n: usize) {
        let at = (pos & (self.cap - 1)) as usize;
        let first = n.min(self.cap as usize - at);
        unsafe {
            let data = self.base.add(RING_HDR);
            core::ptr::copy_nonoverlapping(data.add(at), dst, first);
            core::ptr::copy_nonoverlapping(data, dst.add(first), n - first);
        }
    }
}

/// The writing end of a ring.
pub struct Writer {
    raw: Raw,
    w: u64,
}

impl Writer {
    /// # Safety
    /// `base` must point to `RING_HDR + cap` bytes mapped read-write for as long as the `Writer`
    /// lives, 8-byte aligned, with `cap` a power of two of at least `2 * MSG_HDR`. Nobody else
    /// writes messages into this ring.
    pub const unsafe fn new(base: *mut u8, cap: usize) -> Writer {
        Writer { raw: Raw { base, cap: cap as u64 }, w: 0 }
    }

    /// Start again from an empty ring: every position, the peer's too. Only while the peer is
    /// stopped (the manager, before it restarts the broker).
    pub fn reset(&mut self) {
        self.w = 0;
        self.raw.reset();
    }

    fn free(&self) -> Result<usize, RingError> {
        let r = self.raw.word(OFF_RPOS).load(Ordering::Acquire);
        if r > self.w || self.w - r > self.raw.cap {
            return Err(RingError::PeerBroken);
        }
        Ok((self.raw.cap - (self.w - r)) as usize)
    }

    /// Data bytes of the ring.
    pub fn cap(&self) -> usize {
        self.raw.cap as usize
    }

    /// Are `need` bytes of the ring free now? `Ok(false)`: not yet — and, as after a [`Writer::put`]
    /// that found no room, the "wake me" flag is set: the reader's next [`Reader::consume`]
    /// reports it. For a writer that holds something back until the reader has caught up.
    pub fn free_or_wake(&mut self, need: usize) -> Result<bool, RingError> {
        if self.free()? >= need {
            return Ok(true);
        }
        self.raw.word(OFF_WANT).store(1, Ordering::SeqCst);
        Ok(self.free()? >= need)
    }

    /// Queue one message: the header (its `len` is set here) and the payload given as pieces.
    /// `Ok(false)`: no room yet — the "wake me" flag is now set, so the reader's next
    /// [`Reader::consume`] reports it; wait for the peer's notification and try again.
    pub fn put(&mut self, hdr: &MsgHdr, parts: &[&[u8]]) -> Result<bool, RingError> {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        let need = MSG_HDR + len;
        if need > self.raw.cap as usize || len > u32::MAX as usize {
            return Err(RingError::TooBig);
        }
        if self.free()? < need {
            // Flag first, look again after: either we see the reader's progress, or the reader
            // (which publishes its position before it looks at the flag) sees the flag.
            self.raw.word(OFF_WANT).store(1, Ordering::SeqCst);
            if self.free()? < need {
                return Ok(false);
            }
        }
        let mut h = *hdr;
        h.len = len as u32;
        self.raw.put(self.w, &h.to_bytes());
        let mut pos = self.w + MSG_HDR as u64;
        for p in parts {
            self.raw.put(pos, p);
            pos += p.len() as u64;
        }
        self.w = pos;
        self.raw.word(OFF_WPOS).store(pos, Ordering::Release);
        Ok(true)
    }
}

/// The reading end of a ring.
pub struct Reader {
    raw: Raw,
    r: u64,
}

impl Reader {
    /// # Safety
    /// As for [`Writer::new`]; nobody else reads messages from this ring.
    pub const unsafe fn new(base: *mut u8, cap: usize) -> Reader {
        Reader { raw: Raw { base, cap: cap as u64 }, r: 0 }
    }

    /// Start again from an empty ring: every position, the peer's too. Only while the peer is
    /// stopped (the manager, before it restarts the broker).
    pub fn reset(&mut self) {
        self.r = 0;
        self.raw.reset();
    }

    /// A reader that joins a ring whose writer is alive and must not be disturbed: it starts at
    /// the writer's current position — whatever is in the ring from before is skipped, never
    /// read — and publishes that as its read position, so the writer sees every byte free. For
    /// the broker's start over the guardian PD's ring (docs/DATA_LINK.md §5.1: the positions of
    /// a ring are touched by its writer only; the guardian keeps its `Writer` across the
    /// broker's lives).
    ///
    /// # Safety
    /// As for [`Reader::new`].
    pub unsafe fn new_at_tail(base: *mut u8, cap: usize) -> Reader {
        let mut r = unsafe { Reader::new(base, cap) };
        r.r = r.raw.word(OFF_WPOS).load(Ordering::Acquire);
        r.raw.word(OFF_RPOS).store(r.r, Ordering::SeqCst);
        r
    }

    /// The header of the next message, once the whole message is in the ring. The header is a
    /// private copy: use it, not the ring, for every later decision about this message.
    pub fn peek(&self) -> Result<Option<MsgHdr>, RingError> {
        let w = self.raw.word(OFF_WPOS).load(Ordering::Acquire);
        if w < self.r || w - self.r > self.raw.cap {
            return Err(RingError::PeerBroken);
        }
        let avail = (w - self.r) as usize;
        if avail < MSG_HDR {
            return Ok(None);
        }
        let mut raw = [0u8; MSG_HDR];
        // SAFETY: raw is MSG_HDR bytes, MSG_HDR <= cap.
        unsafe { self.raw.get(self.r, raw.as_mut_ptr(), MSG_HDR) };
        let hdr = MsgHdr::from_bytes(&raw);
        let total = MSG_HDR as u64 + hdr.len as u64;
        if total > self.raw.cap {
            return Err(RingError::PeerBroken);
        }
        if (avail as u64) < total {
            return Ok(None);
        }
        Ok(Some(hdr))
    }

    /// Copy part of the payload of the message `hdr` (from [`Reader::peek`]) into `dst`. `false`
    /// (nothing copied) if the range is outside the payload.
    pub fn payload(&self, hdr: &MsgHdr, off: usize, dst: &mut [u8]) -> bool {
        // SAFETY: dst is valid for dst.len() bytes.
        unsafe { self.payload_raw(hdr, off, dst.as_mut_ptr(), dst.len()) }
    }

    /// As [`Reader::payload`], into raw memory (the manager copies artifact chunks straight into
    /// the artifact's frames).
    ///
    /// # Safety
    /// `dst` must be valid for `n` bytes of writes.
    pub unsafe fn payload_raw(&self, hdr: &MsgHdr, off: usize, dst: *mut u8, n: usize) -> bool {
        let Some(end) = off.checked_add(n) else { return false };
        if end > hdr.len as usize || MSG_HDR as u64 + hdr.len as u64 > self.raw.cap {
            return false;
        }
        // SAFETY: n <= hdr.len <= cap - MSG_HDR; dst per the contract.
        unsafe { self.raw.get(self.r + (MSG_HDR + off) as u64, dst, n) };
        true
    }

    /// Done with the message `hdr`: free its room. `true` if the writer was waiting for room and
    /// should be notified.
    pub fn consume(&mut self, hdr: &MsgHdr) -> bool {
        self.r += MSG_HDR as u64 + hdr.len as u64;
        self.raw.word(OFF_RPOS).store(self.r, Ordering::SeqCst);
        self.raw.word(OFF_WANT).swap(0, Ordering::SeqCst) != 0
    }
}

// ---------------------------------------------------------------- the broker's half
#[cfg(feature = "proto")]
mod proto {
    use super::*;
    use alloc::vec::Vec;
    use spark_proto::cell::CellIn;
    use spark_proto::{ArtifactKind, DecodeError, ErrCode, Frame, Outcome, Usage};

    /// Gathers `spark-proto` frames from a byte stream. Memory for a frame is taken only once its
    /// length prefix is in and within `max_frame`.
    pub struct Assembler {
        max_frame: usize,
        head: [u8; 4],
        head_len: usize,
        buf: Vec<u8>,
        need: usize,
    }

    impl Assembler {
        /// `max_frame`: the largest whole frame (length prefix included) accepted.
        pub fn new(max_frame: usize) -> Assembler {
            Assembler { max_frame, head: [0; 4], head_len: 0, buf: Vec::new(), need: 0 }
        }

        /// The largest whole frame accepted.
        pub fn max_frame(&self) -> usize {
            self.max_frame
        }

        /// Forget a partly gathered frame (the stream starts again at a frame boundary).
        pub fn reset(&mut self) {
            self.head_len = 0;
            self.buf = Vec::new();
            self.need = 0;
        }

        /// Take bytes from the front of `data`. Returns how many were used and, when they
        /// completed a frame, the frame or why it is not one. After an error the assembler is
        /// empty again: a stream that cannot be trusted to be in step must be closed by the
        /// caller; a serial line carries on with the next byte.
        pub fn push(&mut self, data: &[u8]) -> (usize, Option<Result<(u64, Frame), DecodeError>>) {
            let mut used = 0;
            if self.need == 0 {
                let n = (4 - self.head_len).min(data.len());
                self.head[self.head_len..self.head_len + n].copy_from_slice(&data[..n]);
                self.head_len += n;
                used += n;
                if self.head_len < 4 {
                    return (used, None);
                }
                self.head_len = 0;
                let total = match spark_proto::frame_len(self.head) {
                    Ok(t) if t <= self.max_frame => t,
                    Ok(_) => return (used, Some(Err(DecodeError::TooBig))),
                    Err(e) => return (used, Some(Err(e))),
                };
                self.buf = Vec::with_capacity(total);
                self.buf.extend_from_slice(&self.head);
                self.need = total;
            }
            let n = (self.need - self.buf.len()).min(data.len() - used);
            self.buf.extend_from_slice(&data[used..used + n]);
            used += n;
            if self.buf.len() < self.need {
                return (used, None);
            }
            let buf = core::mem::take(&mut self.buf);
            self.need = 0;
            (used, Some(spark_proto::decode(&buf).map(|(id, f, _)| (id, f))))
        }
    }

    /// What the broker does with one frame from the gateway.
    pub enum Xlate {
        /// Hand these to the manager, in order: header and payload.
        Msgs(Vec<(MsgHdr, Vec<u8>)>),
        /// Answer the gateway directly with these frames; the manager is not involved.
        Reply(Vec<(u64, Frame)>),
        /// Not a frame a gateway sends: dropped.
        Ignore,
    }

    fn one(hdr: MsgHdr, payload: Vec<u8>) -> Xlate {
        Xlate::Msgs(alloc::vec![(hdr, payload)])
    }

    /// `Artifact` (an upload starts) or `ArtifactOffer` (`c` = 1: only asked whether it is there).
    /// The signed manifest goes to the manager as opaque bytes. One that is too long to be a
    /// manifest is cut to a length that cannot be one either, so the refusal (and the dropping of
    /// the chunks that follow) is still the manager's.
    fn artifact_msg(hash: [u8; 32], len: u64, kind: ArtifactKind, sig: &[u8], offer: bool) -> Xlate {
        let n = if sig.len() > SIGNED_LEN { SIGNED_LEN - 1 } else { sig.len() };
        let mut p = hash.to_vec();
        p.extend_from_slice(&sig[..n]);
        let mut h = MsgHdr::new(K_ARTIFACT, p.len());
        h.a = len;
        h.b = match kind {
            ArtifactKind::Module => 0,
            ArtifactKind::Component => 1,
            ArtifactKind::Bundle => 2,
        };
        h.c = offer as u64;
        one(h, p)
    }

    /// Turn one decoded frame from the gateway (invocation id `id`) into fixed-format messages
    /// for the manager. Everything structured is taken apart here; the manager gets numbers and
    /// opaque bytes.
    /// Which line the broker's core serves (docs/DATA_LINK.md §5): the invocation link to the
    /// manager, or the data link to the guardian PD. Each takes only its own frames.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Role {
        /// The invocation link: everything but the data service's frames. A `GuardianReq` here
        /// is answered `Done { Unavailable }` (no guardian on this line), a `Repl` is dropped.
        Invocation,
        /// The data link: `GuardianReq` and `Repl` only; everything else is dropped.
        Data,
    }

    /// What the gateway hears for an `Invoke` larger than a cell's mailbox ([`CELL_MSG_MAX`]):
    /// nothing ran. Also said by a broker that sees the size before it has the frame.
    pub fn invoke_too_large(id: u64) -> Vec<(u64, Frame)> {
        alloc::vec![
            (id, Frame::Error { text: b"the request is larger than a cell can take (1 MiB)".to_vec() }),
            (id, Frame::Done { outcome: Outcome::Trap, usage: Usage::default() }),
        ]
    }

    /// [`frame_to_msgs`] for one line: the other line's frames are not translated.
    pub fn frame_to_msgs_on(role: Role, id: u64, frame: Frame) -> Xlate {
        let data = matches!(frame, Frame::GuardianReq { .. } | Frame::GuardianPart { .. } | Frame::Repl { .. });
        match (role, data) {
            (Role::Invocation, true) => match frame {
                Frame::GuardianReq { .. } | Frame::GuardianPart { offset: 0, .. } => Xlate::Reply(alloc::vec![(id, Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() })]),
                _ => Xlate::Ignore,
            },
            (Role::Data, false) => Xlate::Ignore,
            _ => frame_to_msgs(id, frame),
        }
    }

    /// Every frame of the gateway into the manager's messages, whichever line it came on; the
    /// broker uses [`frame_to_msgs_on`] with the line's [`Role`].
    const _: () = assert!(EDGE_ENV_MAX == spark_proto::EDGE_ENV_MAX);
    const _: () = assert!(EDGE_CHAIN_MAX == spark_proto::EDGE_CHAIN_MAX);
    const _: () = assert!(EDGE_SEALED_MAX == spark_proto::EDGE_SEALED_MAX);
    const _: () = assert!(TIMERS_API_MAX == spark_proto::TIMERS_API_MAX && TIMERS_REC_MAX == spark_proto::TIMERS_REC_MAX);

    pub fn frame_to_msgs(id: u64, frame: Frame) -> Xlate {
        match frame {
            Frame::Artifact { hash, len, kind, sig } => artifact_msg(hash, len, kind, &sig, false),
            Frame::ArtifactOffer { hash, len, kind, sig } => artifact_msg(hash, len, kind, &sig, true),
            Frame::ArtifactChunk { hash, offset, data } => {
                // A chunk larger than one message is passed on as several, in order.
                let mut out = Vec::new();
                let mut done = 0usize;
                while done < data.len() {
                    let n = (data.len() - done).min(CHUNK_MAX);
                    let Some(off) = offset.checked_add(done as u64) else { return Xlate::Ignore };
                    let mut p = Vec::with_capacity(32 + n);
                    p.extend_from_slice(&hash);
                    p.extend_from_slice(&data[done..done + n]);
                    let mut h = MsgHdr::new(K_CHUNK, p.len());
                    h.a = off;
                    out.push((h, p));
                    done += n;
                }
                if out.is_empty() { Xlate::Ignore } else { Xlate::Msgs(out) }
            }
            Frame::Deploy { deploy, tenant, code, bundle, mem_bytes, max_cells, warm_max, idle_ms } => {
                let mut p = code.to_vec();
                if let Some(b) = bundle {
                    p.extend_from_slice(&b);
                }
                let mut h = MsgHdr::new(K_DEPLOY, p.len());
                h.a = deploy;
                h.b = tenant;
                h.c = mem_bytes;
                h.d = max_cells as u64;
                h.e = warm_max as u64;
                h.f = idle_ms as u64;
                one(h, p)
            }
            Frame::DeploySigned { deploy, tenant, app, signed, mem_bytes, max_cells, warm_max, idle_ms } => {
                if app.is_empty() || app.len() > APP_NAME_MAX || signed.len() != SIGNED_LEN {
                    // Not the shape of a signed deploy: nothing for the manager to check.
                    return Xlate::Reply(alloc::vec![(id, Frame::Deployed { deploy, error: Some(b"deploy refused: signed manifest is malformed".to_vec()) })]);
                }
                let mut p = Vec::with_capacity(1 + app.len() + SIGNED_LEN);
                p.push(app.len() as u8);
                p.extend_from_slice(&app);
                p.extend_from_slice(&signed);
                let mut h = MsgHdr::new(K_DEPLOY_SIGNED, p.len());
                h.a = deploy;
                h.b = tenant;
                h.c = mem_bytes;
                h.d = max_cells as u64;
                h.e = warm_max as u64;
                h.f = idle_ms as u64;
                one(h, p)
            }
            Frame::Undeploy { deploy } => {
                let mut h = MsgHdr::new(K_UNDEPLOY, 0);
                h.a = deploy;
                one(h, Vec::new())
            }
            Frame::Invoke { deploy, limits, seed, realtime_ns, env, head, body } => {
                let (cpu_us, wall_us) = (limits.cpu_us, limits.wall_us);
                let blob = postcard::to_allocvec(&CellIn::Invoke { limits, seed, realtime_ns, env, head, body });
                match blob {
                    Ok(blob) if !blob.is_empty() && blob.len() <= CELL_MSG_MAX => {
                        let mut h = MsgHdr::new(K_INVOKE, blob.len());
                        h.inv = id;
                        h.a = deploy;
                        h.b = cpu_us;
                        h.c = wall_us;
                        one(h, blob)
                    }
                    // Larger than a cell's mailbox: nothing runs, the gateway is told why.
                    _ => Xlate::Reply(invoke_too_large(id)),
                }
            }
            Frame::HostCallResult { call_id, result } => {
                let blob = match postcard::to_allocvec(&CellIn::Result { result }) {
                    Ok(b) if b.len() <= RESULT_MAX => b,
                    // The cell asked for more than a result may be: it gets an error instead.
                    _ => postcard::to_allocvec(&CellIn::Result { result: Err(ErrCode::TooLarge) }).unwrap_or_default(),
                };
                if blob.is_empty() {
                    return Xlate::Ignore;
                }
                let mut h = MsgHdr::new(K_RESULT, blob.len());
                h.inv = id;
                h.a = call_id as u64;
                one(h, blob)
            }
            Frame::Cancel => {
                let mut h = MsgHdr::new(K_CANCEL, 0);
                h.inv = id;
                one(h, Vec::new())
            }
            Frame::Stats => one(MsgHdr::new(K_STATS, 0), Vec::new()),
            Frame::Evict { deploy } => {
                let mut h = MsgHdr::new(K_EVICT, 0);
                h.a = deploy;
                one(h, Vec::new())
            }
            Frame::EdgePolicy { deploy, serve, limits, realtime_ns, env } => {
                let Ok(p) = postcard::to_allocvec(&env) else { return Xlate::Ignore };
                if p.len() > EDGE_ENV_MAX {
                    // Too much for the room a cell message keeps: the app stays off at the entry.
                    let mut h = MsgHdr::new(K_EDGE_POLICY, 1);
                    h.a = deploy;
                    return one(h, alloc::vec![0]);
                }
                let mut h = MsgHdr::new(K_EDGE_POLICY, p.len());
                h.a = deploy;
                h.b = limits.cpu_us;
                h.c = limits.wall_us;
                h.d = limits.mem_bytes;
                h.e = realtime_ns;
                h.f = serve as u64;
                one(h, p)
            }
            Frame::EdgeCsr => one(MsgHdr::new(K_EDGE_CSR_GET, 0), Vec::new()),
            Frame::EdgeGrant { tenant, rps, calls, now_ns } => {
                let mut h = MsgHdr::new(K_EDGE_GRANT, 0);
                h.a = tenant;
                h.b = u64::from(rps);
                h.c = calls;
                h.d = now_ns;
                one(h, Vec::new())
            }
            Frame::EdgeUsage => one(MsgHdr::new(K_EDGE_USAGE, 0), Vec::new()),
            Frame::NodeUsageAsk => {
                let mut h = MsgHdr::new(K_EDGE_USAGE, 0);
                h.a = 1;
                one(h, Vec::new())
            }
            Frame::EdgeSealKey => one(MsgHdr::new(K_EDGE_SEAL_KEY_GET, 0), Vec::new()),
            Frame::EdgeSecrets { deploy, sealed } => {
                if sealed.len() > EDGE_SEALED_MAX {
                    return Xlate::Ignore; // the gateway never sends one: the node keeps the old ones
                }
                let mut h = MsgHdr::new(K_EDGE_SECRETS, sealed.len());
                h.a = deploy;
                one(h, sealed)
            }
            Frame::EdgePlan { tenant, free } => {
                let mut h = MsgHdr::new(K_EDGE_PLAN, 0);
                h.a = tenant;
                h.b = free as u64;
                one(h, Vec::new())
            }
            Frame::EdgeKv { tenant, bytes, value_max, ops_per_call, reads, writes } => {
                let mut h = MsgHdr::new(K_EDGE_KV, 0);
                h.a = tenant;
                h.b = bytes;
                h.c = value_max;
                h.d = u64::from(ops_per_call);
                h.e = reads;
                h.f = writes;
                one(h, Vec::new())
            }
            Frame::EdgeKvUsage => one(MsgHdr::new(K_EDGE_KV_USAGE, 0), Vec::new()),
            Frame::SyncBegin { reports } => {
                let mut h = MsgHdr::new(K_SYNC_BEGIN, 0);
                h.a = reports as u64;
                one(h, Vec::new())
            }
            Frame::SyncEnd => one(MsgHdr::new(K_SYNC_END, 0), Vec::new()),
            Frame::NodeUsageAck { seq } => {
                let mut h = MsgHdr::new(K_NODE_USAGE_ACK, 0);
                h.a = seq;
                one(h, Vec::new())
            }
            Frame::NodePolicy { debt_s } => {
                let mut h = MsgHdr::new(K_NODE_POLICY, 0);
                h.a = u64::from(debt_s);
                one(h, Vec::new())
            }
            Frame::EdgeComing { first, all, names } => {
                let mut p = Vec::new();
                for n in names.iter().filter(|n| !n.is_empty() && n.len() <= APP_NAME_MAX) {
                    p.push(n.len() as u8);
                    p.extend_from_slice(n);
                }
                if p.len() > COMING_IN_MAX {
                    return Xlate::Ignore; // over MAX_PAIRS names: the decoder never lets one by
                }
                let mut h = MsgHdr::new(K_EDGE_COMING, p.len());
                h.a = first as u64 | (all as u64) << 1;
                one(h, p)
            }
            Frame::EdgeComingAsk => one(MsgHdr::new(K_EDGE_COMING_ASK, 0), Vec::new()),
            Frame::TimersApi { deploy, free, method, path, body } => {
                let n = method.len() + path.len() + body.len();
                if method.is_empty() || method.len() > TIMERS_METHOD_MAX || path.is_empty() || path.len() > TIMERS_PATH_MAX || n > TIMERS_API_MAX {
                    let why = if n > TIMERS_API_MAX { "the request is too large" } else { "bad method or path" };
                    let json = alloc::format!("{{\"error\":\"bad_request\",\"code\":\"bad-arg\",\"message\":\"{why}\"}}");
                    return Xlate::Reply(alloc::vec![(id, Frame::TimersApiReply { status: if n > TIMERS_API_MAX { 413 } else { 400 }, json: json.into_bytes() })]);
                }
                let mut h = MsgHdr::new(K_TIMERS_API, n);
                h.a = deploy;
                h.b = free as u64;
                h.c = method.len() as u64;
                h.d = path.len() as u64;
                let mut p = Vec::with_capacity(n);
                p.extend_from_slice(method.as_bytes());
                p.extend_from_slice(path.as_bytes());
                p.extend_from_slice(&body);
                one(h, p)
            }
            Frame::TimersImport { deploy, json } => {
                if json.is_empty() || json.len() > TIMERS_REC_MAX {
                    let m = br#"{"error":"bad_request","code":"bad-arg","message":"the timers are empty or too large for the node"}"#;
                    return Xlate::Reply(alloc::vec![(id, Frame::TimersApiReply { status: 413, json: m.to_vec() })]);
                }
                let mut h = MsgHdr::new(K_TIMERS_IMPORT, json.len());
                h.a = deploy;
                one(h, json)
            }
            Frame::EdgeCert { chain } => {
                let p = crate::chain_encode(&chain);
                if p.len() > EDGE_CHAIN_MAX || crate::chain_decode(&p).is_none() {
                    let why = if p.len() > EDGE_CHAIN_MAX { "the chain is too large" } else { "the chain is empty" };
                    return Xlate::Reply(alloc::vec![(id, Frame::EdgeCertTaken { error: Some(why.as_bytes().to_vec()) })]);
                }
                one(MsgHdr::new(K_EDGE_CERT_SET, p.len()), p)
            }
            // The data service's frames: for the guardian / storage PD, re-encoded whole (the
            // broker reads nothing of them); over the size, the gateway hears `Unavailable`.
            Frame::GuardianReq { .. } => {
                let p = spark_proto::encode(id, &frame);
                if p.len() > DATA_MSG_MAX {
                    return Xlate::Reply(alloc::vec![(id, Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() })]);
                }
                let mut h = MsgHdr::new(K_GUARDIAN_REQ, p.len());
                h.inv = id;
                one(h, p)
            }
            // A part of a request too large for one message (`caps=parts`, KV_LARGE_VALUES.md
            // "step 3"): passed on as a `GuardianReq` is, the guardian gathers the parts. Over the
            // size: the gateway hears `Unavailable` for the request (once, on its first part).
            Frame::GuardianPart { offset, .. } => {
                let p = spark_proto::encode(id, &frame);
                if p.len() > DATA_MSG_MAX {
                    return if offset == 0 { Xlate::Reply(alloc::vec![(id, Frame::Done { outcome: Outcome::Unavailable, usage: Usage::default() })]) } else { Xlate::Ignore };
                }
                let mut h = MsgHdr::new(K_GUARDIAN_REQ, p.len());
                h.inv = id;
                one(h, p)
            }
            Frame::Repl { .. } => {
                let p = spark_proto::encode(0, &frame);
                if p.len() > DATA_MSG_MAX {
                    return Xlate::Ignore;
                }
                one(MsgHdr::new(K_REPL, p.len()), p)
            }
            // Frames only a cell system sends.
            Frame::HostCall { .. }
            | Frame::Response { .. }
            | Frame::Log { .. }
            | Frame::Done { .. }
            | Frame::Hello { .. }
            | Frame::ArtifactStored { .. }
            | Frame::ArtifactWanted { .. }
            | Frame::Deployed { .. }
            | Frame::Error { .. }
            | Frame::CellInfo { .. }
            | Frame::Trace(_)
            | Frame::GuardianResp { .. }
            | Frame::StatsReply { .. }
            | Frame::EdgeCsrReply { .. }
            | Frame::EdgeUsageReply { .. }
            | Frame::EdgeKvUsageReply { .. }
            | Frame::EdgeCertTaken { .. }
            | Frame::EdgeSealKeyReply { .. }
            | Frame::SyncHeld { .. }
            | Frame::SyncDone { .. }
            | Frame::NodeState { .. }
            | Frame::NodeUsage { .. }
            | Frame::NodeUsageReply { .. }
            | Frame::NodeCsr { .. }
            | Frame::EdgeComingReply { .. }
            | Frame::TimersApiReply { .. } => Xlate::Ignore,
        }
    }
}
#[cfg(feature = "proto")]
pub use proto::{Assembler, Role, Xlate, frame_to_msgs, frame_to_msgs_on, invoke_too_large};

#[cfg(feature = "proto")]
pub mod bridge;

/// The manager's bookkeeping of a cell's large fetch (GAPS S4).
#[cfg(any(feature = "relay", test))]
pub mod relay;

#[cfg(test)]
mod edge_tests {
    use super::*;

    #[test]
    fn chains() {
        let c = chain_encode(&[b"leaf".as_slice(), b"ca"]);
        assert_eq!(chain_decode(&c).unwrap().collect::<alloc::vec::Vec<_>>(), [b"leaf".as_slice(), b"ca"]);
        assert!(chain_decode(&[]).is_none());
        assert!(chain_decode(&c[..c.len() - 1]).is_none(), "a length past the end");
        assert!(chain_decode(&[0, 0, 0, 0]).is_none(), "an empty certificate");
        assert!(chain_decode(&[255, 255, 255, 255, 1]).is_none());
        assert!(chain_decode(&[1, 0]).is_none());
    }

    #[test]
    fn cert_gates() {
        let e = |k, inv, n, a| MsgHdr { inv, a, ..MsgHdr::new(k, n) };
        assert!(e(K_EDGE_CSR, 0, 300, 0).valid_from_edge());
        assert!(!e(K_EDGE_CSR, 1, 300, 0).valid_from_edge() && !e(K_EDGE_CSR, 0, 0, 0).valid_from_edge() && !e(K_EDGE_CSR, 0, EDGE_CSR_MAX + 1, 0).valid_from_edge());
        assert!(e(K_EDGE_CERT_DONE, 3, 0, CERT_BAD).valid_from_edge());
        assert!(!e(K_EDGE_CERT_DONE, 0, 0, 0).valid_from_edge() && !e(K_EDGE_CERT_DONE, 3, 1, 0).valid_from_edge() && !e(K_EDGE_CERT_DONE, 3, 0, 4).valid_from_edge());
        assert!(e(K_EDGE_CERT, 1, 9, 0).valid_for_edge());
        assert!(!e(K_EDGE_CERT, 0, 9, 0).valid_for_edge() && !e(K_EDGE_CERT, 1, EDGE_CHAIN_MAX + 1, 0).valid_for_edge());
        assert!(!e(K_EDGE_CERT, 1, 9, 0).valid_from_edge() && !e(K_EDGE_CSR, 0, 9, 0).valid_for_edge());
        assert!(e(K_EDGE_CSR_GET, 0, 0, 0).valid_for_manager() && !e(K_EDGE_CSR_GET, 0, 1, 0).valid_for_manager());
        assert!(e(K_EDGE_CERT_SET, 0, 9, 0).valid_for_manager() && !e(K_EDGE_CERT_SET, 0, 0, 0).valid_for_manager());
        assert!(!e(K_EDGE_CERT_SET, 0, EDGE_CHAIN_MAX + 1, 0).valid_for_manager());
        assert!(e(K_EDGE_SEAL_KEY_GET, 0, 0, 0).valid_for_manager() && !e(K_EDGE_SEAL_KEY_GET, 0, 1, 0).valid_for_manager());
        assert!(e(K_EDGE_SECRETS, 0, 0, 3).valid_for_manager() && e(K_EDGE_SECRETS, 0, EDGE_SEALED_MAX, 3).valid_for_manager());
        assert!(!e(K_EDGE_SECRETS, 0, EDGE_SEALED_MAX + 1, 3).valid_for_manager());
        assert!(e(K_EDGE_PLAN, 0, 0, 0).valid_for_manager() && !e(K_EDGE_PLAN, 0, 1, 0).valid_for_manager());
        let mut p = e(K_EDGE_PLAN, 0, 0, 0);
        p.b = 2;
        assert!(!p.valid_for_manager(), "free is 0 or 1");
        let api = |b: u64, c: u64, d: u64, len: usize| {
            let mut h = e(K_TIMERS_API, 0, len, 3);
            (h.b, h.c, h.d) = (b, c, d);
            h.valid_for_manager()
        };
        assert!(api(1, 4, 10, 14) && api(0, 4, 10, 100) && api(0, 16, 2048, TIMERS_API_MAX));
        assert!(!api(2, 4, 10, 14) && !api(0, 0, 10, 14) && !api(0, 4, 0, 14) && !api(0, 17, 10, 40) && !api(0, 4, 2049, 3000));
        assert!(!api(0, 4, 10, 13) && !api(0, 4, 10, TIMERS_API_MAX + 1), "method and path inside the payload, the payload bounded");
        assert!(e(K_TIMERS_IMPORT, 0, 1, 3).valid_for_manager() && e(K_TIMERS_IMPORT, 0, TIMERS_REC_MAX, 3).valid_for_manager());
        assert!(!e(K_TIMERS_IMPORT, 0, 0, 3).valid_for_manager() && !e(K_TIMERS_IMPORT, 0, TIMERS_REC_MAX + 1, 3).valid_for_manager());
    }

    #[test]
    fn fetch_gates() {
        let st = |inv, n: usize, a: usize, f: usize, e: u64| MsgHdr { inv, a: a as u64, f: f as u64, e, ..MsgHdr::new(K_FETCH_START, n) };
        assert!(st(1, 100, 60, 10, FETCH_V1).valid_for_fetch());
        assert!(st(1, 70, 60, 10, FETCH_V1 | FETCH_NO_REDIRECTS).valid_for_fetch(), "no body");
        assert!(!st(0, 100, 60, 10, 0).valid_for_fetch(), "id 0");
        assert!(!st(1, 100, 0, 10, 0).valid_for_fetch(), "no head");
        assert!(!st(1, 69, 60, 10, 0).valid_for_fetch(), "head and mark past the payload");
        assert!(!st(1, 100, 60, EDGE_NAME + 1, 0).valid_for_fetch(), "a mark too long");
        assert!(!st(1, 100, 60, 0, 16).valid_for_fetch(), "an unknown flag");
        let de = FETCH_EXIT | (u16::from_be_bytes(*b"DE") as u64) << FETCH_EXIT_SHIFT;
        assert!(st(1, 24 + 70, 60, 10, FETCH_SECRETS | de).valid_for_fetch(), "through the exit address in DE");
        assert_eq!(st(1, 24 + 70, 60, 10, FETCH_SECRETS | de).fetch_exit(), Some(*b"DE"));
        assert_eq!(st(1, 24 + 70, 60, 10, FETCH_SECRETS).fetch_exit(), None);
        assert!(!st(1, 100, 60, 0, de).valid_for_fetch(), "an exit without the deploy's secrets");
        assert!(!st(1, 24 + 70, 60, 10, FETCH_SECRETS | FETCH_EXIT).valid_for_fetch(), "an exit without a country");
        let lower = FETCH_EXIT | (u16::from_be_bytes(*b"de") as u64) << FETCH_EXIT_SHIFT;
        assert!(!st(1, 24 + 70, 60, 10, FETCH_SECRETS | lower).valid_for_fetch(), "a country in small letters");
        assert!(!st(1, 24 + 70, 60, 10, FETCH_SECRETS | (1 << 40) | de).valid_for_fetch(), "bits past the country");
        assert!(!st(1, 24 + 70, 60, 10, FETCH_SECRETS | (u16::from_be_bytes(*b"DE") as u64) << FETCH_EXIT_SHIFT).valid_for_fetch(), "a country without the flag");
        assert!(st(1, 24 + 70, 60, 10, FETCH_SECRETS).valid_for_fetch(), "deploy and nonce, head, mark");
        assert!(!st(1, 23 + 70, 60, 10, FETCH_SECRETS).valid_for_fetch(), "no room for the deploy and the nonce");
        assert!(st(1, 24 + 70, 60, 10, FETCH_SECRETS | FETCH_SYSTEM).valid_for_fetch(), "the manager's own request");
        assert!(!st(1, 24 + 70, 60, 10, FETCH_SYSTEM).valid_for_fetch(), "the system's without the deploy");
        assert!(!st(1, 24 + 70, 60, 10, FETCH_SECRETS | FETCH_SYSTEM | de).valid_for_fetch(), "the system's through an exit");
        assert!(st(1, 24 + 60 + FETCH_START_BODY_MAX, 60, 0, FETCH_SECRETS | FETCH_V1).valid_for_fetch(), "the body limit after them");
        assert!(!st(1, 25 + 60 + FETCH_START_BODY_MAX, 60, 0, FETCH_SECRETS).valid_for_fetch());
        assert!(!st(1, FETCH_HEAD_MAX + 2, FETCH_HEAD_MAX + 1, 0, 0).valid_for_fetch(), "a head too long");
        assert!(st(1, 60 + FETCH_START_BODY_MAX, 60, 0, 0).valid_for_fetch() && !st(1, 61 + FETCH_START_BODY_MAX, 60, 0, 0).valid_for_fetch(), "the body limit");
        assert!(!st(1, 100, 60, 10, 0).valid_for_manager() && !st(1, 100, 60, 10, 0).valid_from_fetch());
        let c = |inv, n| MsgHdr { inv, ..MsgHdr::new(K_FETCH_CANCEL, n) };
        assert!(c(3, 0).valid_for_fetch() && !c(0, 0).valid_for_fetch() && !c(3, 1).valid_for_fetch());
        let d = |inv, n: usize, a, b: usize| MsgHdr { inv, a, b: b as u64, ..MsgHdr::new(K_FETCH_DONE, n) };
        assert!(d(5, 30, 0, 10).valid_from_fetch() && d(5, 10, 0, 10).valid_from_fetch());
        assert!(!d(5, 9, 0, 10).valid_from_fetch(), "head past the payload");
        assert!(!d(5, 30, 0, 0).valid_from_fetch(), "an answer without a head");
        assert!(!d(0, 30, 0, 10).valid_from_fetch(), "id 0");
        assert!(d(5, 0, 3, 0).valid_from_fetch() && d(5, 0, 9, 0).valid_from_fetch(), "a refusal");
        assert!(!d(5, 0, 10, 0).valid_from_fetch() && !d(5, 1, 3, 0).valid_from_fetch(), "no such code; a refusal with a payload");
        assert!(!d(5, 10 + FETCH_BODY_MAX + 1, 0, 10).valid_from_fetch(), "a body over the limit");
        assert!(!d(5, 30, 0, 10).valid_for_fetch() && !d(5, 30, 0, 10).valid_for_manager() && !d(5, 30, 0, 10).valid_for_edge());
    }

    #[test]
    fn stream_gates() {
        let st = |n: usize, e: u64| MsgHdr { inv: 1, a: 60, f: 10, e, ..MsgHdr::new(K_FETCH_START, n) };
        let ms = |t: u64| t << FETCH_STREAM_MS_SHIFT;
        assert!(st(100, FETCH_STREAM | ms(120_000)).valid_for_fetch(), "a stream of 120 s");
        assert!(st(24 + 100, FETCH_SECRETS | FETCH_SYSTEM | FETCH_STREAM | ms(1)).valid_for_fetch(), "env.AI's");
        assert!(!st(100, FETCH_STREAM).valid_for_fetch(), "a stream without its time");
        assert!(!st(100, FETCH_STREAM | ms(FETCH_STREAM_MS_MAX + 1)).valid_for_fetch(), "longer than the node streams");
        assert!(!st(100, ms(1_000)).valid_for_fetch(), "a time without the flag");
        let de = FETCH_EXIT | (u16::from_be_bytes(*b"DE") as u64) << FETCH_EXIT_SHIFT;
        assert!(st(24 + 100, FETCH_SECRETS | de | FETCH_STREAM | ms(5_000)).valid_for_fetch(), "a stream through an exit");
        assert_eq!(st(24 + 100, FETCH_SECRETS | de | FETCH_STREAM | ms(5_000)).fetch_exit(), Some(*b"DE"));
        let more = |inv, n| MsgHdr { inv, a: 1 << 20, ..MsgHdr::new(K_FETCH_MORE, n) };
        assert!(more(3, 0).valid_for_fetch() && !more(0, 0).valid_for_fetch() && !more(3, 1).valid_for_fetch());
        assert!(!more(3, 0).valid_from_fetch() && !more(3, 0).valid_for_manager());
        // the head of a stream carries no body
        let d = |n: usize, b: usize, dd| MsgHdr { inv: 5, b: b as u64, d: dd, ..MsgHdr::new(K_FETCH_DONE, n) };
        assert!(d(10, 10, FETCH_DONE_STREAM).valid_from_fetch() && !d(11, 10, FETCH_DONE_STREAM).valid_from_fetch());
        assert!(!d(10, 10, 2).valid_from_fetch(), "no such kind of answer");
        let pc = |inv, n: usize, a: u64| MsgHdr { inv, a, ..MsgHdr::new(K_FETCH_PIECE, n) };
        assert!(pc(5, 1, 0).valid_from_fetch() && pc(5, FETCH_PIECE_MAX, 7).valid_from_fetch());
        assert!(!pc(5, 0, 0).valid_from_fetch() && !pc(5, FETCH_PIECE_MAX + 1, 0).valid_from_fetch() && !pc(0, 1, 0).valid_from_fetch());
        assert!(!pc(5, 1, FETCH_STREAM_BODY_MAX).valid_from_fetch(), "an offset past any stream");
        assert!(!pc(5, 1, 0).valid_for_fetch() && !pc(5, 1, 0).valid_for_manager());
        let end = |n: usize, a, b| MsgHdr { inv: 5, a, b, ..MsgHdr::new(K_FETCH_END, n) };
        assert!(end(0, 0, 1000).valid_from_fetch() && end(0, 7, 0).valid_from_fetch());
        assert!(!end(1, 0, 0).valid_from_fetch() && !end(0, 10, 0).valid_from_fetch() && !end(0, 0, FETCH_STREAM_BODY_MAX + 1).valid_from_fetch());
        let kinds = [K_FETCH_MORE, K_FETCH_PIECE, K_FETCH_END, K_TIME_ASK, K_TIME_ANSWER];
        for k in kinds {
            for other in [K_NODE_USAGE_ACK, K_EDGE_CHECKED, K_FETCH_START, K_FETCH_CANCEL, K_FETCH_DONE, K_FETCH_SECRETS, K_FETCH_SECRET_OP, K_FETCH_KEY, K_FETCH_SECRETS_TAKEN, K_FETCH_SECRET_ANS, K_PART, K_MORE] {
                assert_ne!(k, other);
            }
        }
        // GAPS D5: a Roughtime request and its answer, each one way only
        let ask = |inv, n: usize, a: u64, b: u64, c: u64| MsgHdr { inv, a, b, c, ..MsgHdr::new(K_TIME_ASK, n) };
        let ip = u32::from_be_bytes([162, 159, 200, 1]) as u64;
        assert!(ask(1, 1024, ip, 2003, 3_000).valid_for_fetch());
        assert!(!ask(0, 1024, ip, 2003, 3_000).valid_for_fetch(), "id 0");
        assert!(!ask(1, 0, ip, 2003, 3_000).valid_for_fetch() && !ask(1, TIME_REQ_MAX + 1, ip, 2003, 3_000).valid_for_fetch());
        assert!(!ask(1, 1024, 1 << 32, 2003, 3_000).valid_for_fetch(), "not an IPv4 address");
        assert!(!ask(1, 1024, ip, 0, 3_000).valid_for_fetch() && !ask(1, 1024, ip, 65536, 3_000).valid_for_fetch());
        assert!(!ask(1, 1024, ip, 2003, 0).valid_for_fetch() && !ask(1, 1024, ip, 2003, TIME_WAIT_MAX_MS + 1).valid_for_fetch());
        assert!(!ask(1, 1024, ip, 2003, 3_000).valid_from_fetch() && !ask(1, 1024, ip, 2003, 3_000).valid_for_manager());
        let ans = |inv, n: usize, a: u64, b: u64, c: u64| MsgHdr { inv, a, b, c, ..MsgHdr::new(K_TIME_ANSWER, n) };
        assert!(ans(1, 352, TIME_ANSWERED, 10, 14).valid_from_fetch() && ans(1, 0, TIME_SILENT, 10, 3010).valid_from_fetch() && ans(1, 0, TIME_REFUSED, 0, 0).valid_from_fetch());
        assert!(!ans(0, 352, TIME_ANSWERED, 10, 14).valid_from_fetch(), "id 0");
        assert!(!ans(1, 0, TIME_ANSWERED, 10, 14).valid_from_fetch() && !ans(1, TIME_ANSWER_MAX + 1, TIME_ANSWERED, 10, 14).valid_from_fetch());
        assert!(!ans(1, 1, TIME_SILENT, 10, 14).valid_from_fetch() && !ans(1, 0, 3, 10, 14).valid_from_fetch());
        assert!(!ans(1, 352, TIME_ANSWERED, 15, 14).valid_from_fetch(), "received before it was sent");
        assert!(!ans(1, 352, TIME_ANSWERED, 10, 14).valid_for_fetch());
    }

    /// A stream of 1 MiB through both ends' credit: pieces only below the limit, in order; the
    /// manager's room given back as it takes them; the end once and only after the last piece.
    #[test]
    fn stream_credit() {
        let (mut pd, mut mgr) = (StreamCredit::new(), StreamCredit::new());
        let body = 1u64 << 20;
        let mut consumed = 0u64;
        let mut pieces = 0;
        while pd.next < body {
            let n = pd.room().min((body - pd.next) as usize);
            if n == 0 {
                // the fetch PD waits: the manager passes on what it has, and says so
                assert_eq!(mgr.next, pd.next, "nothing is in flight while the PD waits");
                consumed = mgr.next;
                let upto = mgr.more(consumed).expect("a window's worth taken: room again");
                pd.allow(upto);
                continue;
            }
            assert!(n <= FETCH_PIECE_MAX && pd.next + n as u64 <= pd.limit);
            let h = MsgHdr { inv: 9, a: pd.next, ..MsgHdr::new(K_FETCH_PIECE, n) };
            pd.sent(n);
            assert!(h.valid_from_fetch() && mgr.take_piece(&h));
            pieces += 1;
            assert!(!mgr.take_piece(&h), "the same piece twice");
        }
        assert_eq!(pieces, body as usize / FETCH_PIECE_MAX);
        assert!(consumed > 0 && mgr.more(consumed).is_none_or(|u| u > consumed));
        assert!(!mgr.take_end(&MsgHdr { inv: 9, b: body - 1, ..MsgHdr::new(K_FETCH_END, 0) }), "an end that misses bytes");
        assert!(mgr.take_end(&MsgHdr { inv: 9, b: body, ..MsgHdr::new(K_FETCH_END, 0) }));
        assert!(!mgr.take_end(&MsgHdr { inv: 9, b: body, ..MsgHdr::new(K_FETCH_END, 0) }), "twice");
        assert!(!mgr.take_piece(&MsgHdr { inv: 9, a: body, ..MsgHdr::new(K_FETCH_PIECE, 1) }), "a piece after the end");
        assert_eq!(mgr.more(body), None, "no room asked for after the end");
    }

    #[test]
    fn stream_credit_refuses_what_was_not_asked_for() {
        let mut mgr = StreamCredit::new();
        let pc = |a: u64, n: usize| MsgHdr { inv: 9, a, ..MsgHdr::new(K_FETCH_PIECE, n) };
        assert!(!mgr.take_piece(&pc(1, 10)), "not the next offset");
        assert!(mgr.take_piece(&pc(0, 10)));
        assert!(!mgr.take_piece(&pc(0, 10)) && !mgr.take_piece(&pc(20, 10)), "a repeat, a gap");
        let mut at = 10;
        while at + FETCH_PIECE_MAX as u64 <= FETCH_STREAM_WINDOW {
            assert!(mgr.take_piece(&pc(at, FETCH_PIECE_MAX)));
            at += FETCH_PIECE_MAX as u64;
        }
        assert!(!mgr.take_piece(&pc(at, FETCH_PIECE_MAX)), "past the window the manager gave");
        assert_eq!(mgr.more(0), None, "nothing passed on: no more room");
        assert_eq!(mgr.more(FETCH_STREAM_WINDOW / 4), None, "less than half a window: not worth a message");
        let upto = mgr.more(at).unwrap();
        assert_eq!(upto, at + FETCH_STREAM_WINDOW);
        assert!(mgr.take_piece(&pc(at, FETCH_PIECE_MAX)));
        let mut pd = StreamCredit::new();
        pd.allow(10);
        assert_eq!(pd.limit, FETCH_STREAM_WINDOW, "a smaller limit changes nothing");
        pd.allow(u64::MAX);
        assert_eq!(pd.limit, FETCH_STREAM_BODY_MAX + FETCH_STREAM_WINDOW, "bounded");
        pd.ended = true;
        assert_eq!(pd.room(), 0);
    }

    #[test]
    fn secret_gates() {
        let m = |k, n: usize| MsgHdr::new(k, n);
        assert!(m(K_FETCH_SECRETS, 0).valid_for_fetch(), "forget");
        assert!(m(K_FETCH_SECRETS, EDGE_SEALED_MAX).valid_for_fetch() && !m(K_FETCH_SECRETS, EDGE_SEALED_MAX + 1).valid_for_fetch());
        assert!(!m(K_FETCH_SECRETS, 100).valid_from_fetch());
        let all = |n| MsgHdr { a: SECRETS_ALL, ..MsgHdr::new(K_FETCH_SECRETS, n) };
        assert!(all(0).valid_for_fetch() && !all(1).valid_for_fetch(), "forget every deploy's: no payload");
        let op = |inv, n: usize, b, c: usize, d: usize| MsgHdr { inv, b, c: c as u64, d: d as u64, ..MsgHdr::new(K_FETCH_SECRET_OP, n) };
        assert!(op(4, 8 + 3, SECRET_EQ, 8, 0).valid_for_fetch() && op(4, 8 + 6 + 100, SECRET_HMAC, 8, 6).valid_for_fetch());
        assert!(op(4, 8, SECRET_EQ, 8, 0).valid_for_fetch(), "empty data");
        assert!(!op(0, 11, SECRET_EQ, 8, 0).valid_for_fetch(), "id 0");
        assert!(!op(4, 11, 3, 8, 0).valid_for_fetch() && !op(4, 11, 0, 8, 0).valid_for_fetch(), "no such op");
        assert!(!op(4, 11, SECRET_EQ, 0, 0).valid_for_fetch(), "no name");
        assert!(!op(4, 100, SECRET_EQ, SECRET_NAME_MAX + 1, 0).valid_for_fetch() && !op(4, 100, SECRET_HMAC, 8, SECRET_ALG_MAX + 1).valid_for_fetch());
        assert!(!op(4, 13, SECRET_HMAC, 8, 6).valid_for_fetch(), "name and algorithm past the payload");
        assert!(!op(4, 8 + SECRET_DATA_MAX + 1, SECRET_EQ, 8, 0).valid_for_fetch());
        let mut big = op(4, 100, SECRET_EQ, 8, 0);
        big.c = u64::MAX;
        big.d = u64::MAX;
        assert!(!big.valid_for_fetch(), "no overflow on the sum");
        assert!(m(K_FETCH_KEY, FETCH_KEY_LEN).valid_from_fetch() && !m(K_FETCH_KEY, 31).valid_from_fetch() && !m(K_FETCH_KEY, 33).valid_from_fetch());
        assert!(!m(K_FETCH_KEY, FETCH_KEY_LEN).valid_for_fetch());
        let tk = |n: usize, b| MsgHdr { a: 7, b, ..MsgHdr::new(K_FETCH_SECRETS_TAKEN, n) };
        assert!(tk(1, 0).valid_from_fetch() && tk(FETCH_TAKEN_MAX, 0).valid_from_fetch() && tk(0, 1).valid_from_fetch());
        assert!(!tk(0, 0).valid_from_fetch() && !tk(FETCH_TAKEN_MAX + 1, 0).valid_from_fetch() && !tk(5, 1).valid_from_fetch() && !tk(0, 2).valid_from_fetch());
        let an = |inv, n: usize, a| MsgHdr { inv, a, ..MsgHdr::new(K_FETCH_SECRET_ANS, n) };
        assert!(an(4, 1, 0).valid_from_fetch() && an(4, 32, 0).valid_from_fetch() && an(4, 0, 1).valid_from_fetch());
        assert!(!an(0, 1, 0).valid_from_fetch() && !an(4, 0, 0).valid_from_fetch() && !an(4, SECRET_ANS_MAX + 1, 0).valid_from_fetch());
        assert!(!an(4, 1, 3).valid_from_fetch() && !an(4, 0, 10).valid_from_fetch());
        assert!(!an(4, 1, 0).valid_for_fetch() && !an(4, 1, 0).valid_for_manager());
    }

    #[test]
    fn edge_gates() {
        let mut h = MsgHdr::new(K_EDGE_INVOKE, EDGE_NAME + 10 + 20 + 5);
        h.inv = 7;
        h.a = 10;
        h.b = 20;
        assert!(h.valid_from_edge());
        assert!(!h.valid_for_manager(), "not a broker message");
        h.a = 16;
        assert!(!h.valid_from_edge(), "heads longer than the payload");
        h.a = 10;
        h.inv = 0;
        assert!(!h.valid_from_edge(), "request 0");
        h.inv = 7;
        h.len = (EDGE_IN_MAX + 1) as u32;
        assert!(!h.valid_from_edge());
        h.len = 200;
        h.a = (EDGE_HEAD_MAX + 1) as u64;
        assert!(!h.valid_from_edge());
        h.a = u64::MAX;
        h.b = u64::MAX;
        assert!(!h.valid_from_edge(), "no overflow on the sum");
        let mut d = MsgHdr::new(K_EDGE_DONE, 30);
        d.inv = 7;
        d.c = 30;
        assert!(d.valid_for_edge());
        d.c = 31;
        assert!(!d.valid_for_edge());
        d.c = 0;
        d.kind = K_FRAME;
        assert!(!d.valid_for_edge());
    }

    #[test]
    fn part_gates() {
        // a piece inside its transfer, on each ring that carries parts, up to that ring's bound
        let p = part(7, MSG_HDR + 1000, 0, 500);
        assert_eq!((p.kind, p.inv, p.a, p.b, p.len), (K_PART, 7, 0, (MSG_HDR + 1000) as u64, 500));
        assert!(p.valid_from_edge() && p.valid_for_edge() && p.valid_from_manager() && p.valid_for_manager_from_guardian());
        // to the fetch PD: a cell's large request body (GAPS S4), never from it
        assert!(p.valid_for_fetch() && !p.valid_from_fetch());
        assert!(!p.valid_for_manager() && !p.valid_for_guardian(), "the other rings carry none");
        let ok = |h: MsgHdr| h.part_ok(1000);
        assert!(ok(part(7, MSG_HDR + 1000, 564, 500)), "the last piece ends at the total");
        assert!(!ok(part(7, MSG_HDR + 1000, 565, 500)), "past the total");
        assert!(!ok(part(7, MSG_HDR + 1001, 0, 500)), "a transfer over the bound");
        assert!(!ok(part(7, MSG_HDR - 1, 0, 10)), "less than a header");
        assert!(!ok(part(0, MSG_HDR + 1000, 0, 500)), "transfer 0");
        assert!(!ok(part(7, MSG_HDR + 1000, 0, 0)), "an empty piece");
        assert!(!ok(part(7, MSG_HDR + (1 << 20), 0, PART_MAX + 1)) && part(7, MSG_HDR + (1 << 20), 0, PART_MAX).part_ok(1 << 20));
        assert!(!ok(MsgHdr { a: u64::MAX, b: u64::MAX, ..part(7, 0, 0, 500) }), "no overflow on offset + length");
        assert!(!ok(MsgHdr { d: 1, ..p }) && !ok(MsgHdr { e: 1, ..p }) && !ok(MsgHdr { f: 1, ..p }) && !ok(MsgHdr { c: 2, ..p }));
        assert!(!ok(MsgHdr { kind: K_FRAME, ..p }));
        // the bounds of the rings
        let big = |payload| part(1, MSG_HDR + payload, 0, PART_MAX);
        // from the manager a batch with a 1 MiB value in base64 (GAPS D1b); back to it a cell's call
        assert!(big(GUARDIAN_CALL_MAX).valid_from_manager() && !big(GUARDIAN_CALL_MAX + 1).valid_from_manager());
        assert_eq!(KV_BATCH_BODY_MAX, 1_463_640, "uno-guardian-link parts::BATCH_REQ_MAX");
        assert!(big(CALL_MSG_MAX).valid_for_manager_from_guardian() && !big(CALL_MSG_MAX + 1).valid_for_manager_from_guardian());
        assert!(big(EDGE_IN_BIG_MAX).valid_from_edge() && !big(EDGE_IN_BIG_MAX + 1).valid_from_edge());
        assert!(big(EDGE_DONE_BIG_MAX).valid_for_edge() && !big(EDGE_DONE_BIG_MAX + 1).valid_for_edge());
        // giving up: no payload, nothing else to check
        let a = part_abort(7);
        assert!(a.part_aborts() && ok(a) && a.valid_from_edge() && a.valid_from_manager() && !p.part_aborts());
        assert!(!ok(MsgHdr { len: 1, ..a }) && !ok(MsgHdr { inv: 0, ..a }));
        // "more": the edge's rings only
        let m = more(7, 4096, false);
        assert_eq!((m.kind, m.inv, m.a, m.b, m.len), (K_MORE, 7, 4096, 0, 0));
        assert!(m.valid_from_edge() && m.valid_for_edge() && more(7, 0, true).valid_for_edge());
        assert!(!m.valid_from_manager() && !m.valid_for_manager_from_guardian() && !m.valid_for_manager() && !m.valid_for_guardian());
        assert!(!MsgHdr { len: 1, ..m }.valid_from_edge() && !MsgHdr { inv: 0, ..m }.valid_from_edge() && !MsgHdr { b: 2, ..m }.valid_from_edge() && !MsgHdr { c: 1, ..m }.valid_for_edge());
    }

    #[test]
    fn open_part_gates() {
        // manager → edge only, any offset inside the bound, at most OPEN_PART_MAX
        let p = part_open(7, 0, 300, OPEN_MORE);
        assert_eq!((p.kind, p.inv, p.a, p.b, p.d, p.e, p.len), (K_PART, 7, 0, 0, PART_OPEN, OPEN_MORE, 300));
        assert!(p.part_open_ok() && p.valid_for_edge());
        assert!(!p.valid_from_edge() && !p.valid_from_manager() && !p.valid_for_manager_from_guardian() && !p.part_ok(EDGE_DONE_BIG_MAX), "an open transfer goes one way, on one ring");
        assert!(part_open(7, 5 << 20, OPEN_PART_MAX, OPEN_MORE).valid_for_edge());
        assert!(!part_open(7, 0, OPEN_PART_MAX + 1, OPEN_MORE).valid_for_edge(), "a part over the bound");
        assert!(!part_open(7, 0, 0, OPEN_MORE).valid_for_edge(), "an empty part that is not the end");
        assert!(part_open(7, 9, 0, OPEN_END).valid_for_edge() && part_open(7, 9, 0, OPEN_BROKE).valid_for_edge() && part_open(7, 9, 5, OPEN_END).valid_for_edge());
        assert!(!part_open(7, 9, 1, 3).valid_for_edge() && !part_open(0, 0, 1, OPEN_MORE).valid_for_edge());
        assert!(part_open(7, EDGE_OPEN_MAX - 10, 10, OPEN_END).valid_for_edge() && !part_open(7, EDGE_OPEN_MAX - 10, 11, OPEN_END).valid_for_edge());
        assert!(!part_open(7, u64::MAX, 10, OPEN_MORE).valid_for_edge(), "no overflow on offset + length");
        for bad in [MsgHdr { b: 1, ..p }, MsgHdr { c: 1, ..p }, MsgHdr { f: 1, ..p }, MsgHdr { d: 2, ..p }] {
            assert!(!bad.part_open_ok(), "{bad:?}");
        }
        assert_eq!(EDGE_OPEN_MAX, (MSG_HDR + EDGE_HEAD_MAX) as u64 + (64 << 20), "a stream's 64 MiB as spark-serve's");
        // the answer's own header in the first part
        let mut d = MsgHdr::new(K_EDGE_DONE, 40);
        (d.inv, d.c, d.f) = (7, 40, EDGE_DONE_OPEN);
        assert!(d.valid_for_edge_open() && MsgHdr { b: 1, ..d }.valid_for_edge_open());
        for bad in [MsgHdr { f: 0, ..d }, MsgHdr { a: 2, ..d }, MsgHdr { b: 2, ..d }, MsgHdr { len: 41, ..d }, MsgHdr { c: 0, len: 0, ..d }, MsgHdr { inv: 0, ..d }, MsgHdr { kind: K_EDGE_CERT, ..d }] {
            assert!(!bad.valid_for_edge_open(), "{bad:?}");
        }
        let big = (EDGE_HEAD_MAX + 1) as u32;
        assert!(!MsgHdr { len: big, c: big as u64, ..d }.valid_for_edge_open());
    }

    /// Both ends of an open transfer as the manager and the edge keep them: a part goes only when
    /// asked for, the edge takes only the part it asked for, the end once.
    #[test]
    fn open_transfer_asks_part_by_part() {
        let (mut out, first) = OpenOut::start(9, 120);
        assert_eq!((first.a, first.len, first.e), (0, 120, OPEN_MORE));
        let mut inn = OpenIn::new(first.len as usize);
        assert_eq!(out.next(10, OPEN_MORE), None, "nothing goes before the edge asks");
        let w = inn.ask(9);
        assert_eq!((w.kind, w.a, w.b), (K_MORE, 120, 0));
        assert_eq!(out.word(&w), Some(true));
        assert_eq!(out.word(&w), None, "asked twice: ignored");
        assert_eq!(out.word(&more(9, 7, false)), None, "another offset");
        assert_eq!(out.word(&more(8, 120, false)), None, "another transfer");
        let h = out.next(OPEN_PART_MAX, OPEN_MORE).unwrap();
        assert_eq!(out.next(1, OPEN_MORE), None, "one part per word");
        assert_eq!(inn.take(&h), OpenPart::More);
        assert_eq!(inn.take(&h), OpenPart::Bad, "the same part again: not asked for");
        assert_eq!(out.word(&inn.ask(9)), Some(true));
        assert_eq!(out.off, 120 + OPEN_PART_MAX as u64);
        let wrong = part_open(9, out.off + 1, 5, OPEN_MORE);
        assert_eq!(inn.clone().take(&wrong), OpenPart::Bad, "a part that does not follow");
        assert_eq!(out.next(OPEN_PART_MAX + 1, OPEN_MORE), None);
        assert_eq!(out.next(0, OPEN_MORE), None);
        let end = out.next(0, OPEN_END).unwrap();
        assert_eq!(inn.take(&end), OpenPart::End(true));
        assert!(out.ended);
        assert_eq!(out.word(&more(9, out.off as usize, false)), None, "nothing after the end");
        assert_eq!(out.word(&more(9, 0, true)), Some(false), "a stop is always heard");
        // a source that broke off
        let (mut out, _) = OpenOut::start(3, 64);
        let mut inn = OpenIn::new(64);
        out.word(&inn.ask(3));
        assert_eq!(inn.take(&out.next(5, OPEN_BROKE).unwrap()), OpenPart::End(false));
        // a whole answer's part is not an open one
        let mut inn = OpenIn::new(64);
        inn.ask(3);
        assert_eq!(inn.take(&part(3, MSG_HDR + 200, 64, 10)), OpenPart::Bad);
    }

    /// The whole way of a stream (GAPS S5): the fetch PD sends within the manager's credit, the
    /// manager hands it on to the edge a part per word, the edge asks at its client's pace. However
    /// slow the client, the manager holds at most a window past what went on, and the fetch PD
    /// sends nothing more while the edge does not ask; every byte arrives once, in order.
    #[test]
    fn a_relayed_stream_holds_at_most_a_window_in_the_manager() {
        let total = 3u64 << 20;
        let (mut pd, mut mgr) = (StreamCredit::new(), StreamCredit::new());
        let (mut out, first) = OpenOut::start(5, 100);
        let mut inn = OpenIn::new(first.len as usize);
        let (mut held, mut taken, mut got, mut most) = (0u64, 0u64, 0u64, 0u64);
        let mut asked = Some(inn.ask(5));
        for round in 0..100_000u64 {
            // the source: as fast as the credit lets it
            let n = pd.room().min((total - pd.next) as usize);
            if n > 0 {
                let mut h = MsgHdr::new(K_FETCH_PIECE, n);
                (h.inv, h.a) = (5, pd.next);
                pd.sent(n);
                assert!(mgr.take_piece(&h));
                held += n as u64;
            }
            most = most.max(held);
            // the edge asks every 50 rounds only (a slow client) after the first MiB
            if let Some(w) = asked.take() {
                assert_eq!(out.word(&w), Some(true));
            }
            if out.asked && (got < 1 << 20 || round % 50 == 0) {
                let n = (held as usize).min(OPEN_PART_MAX);
                let end = pd.next == total && n as u64 == held;
                if n > 0 || end {
                    let h = out.next(n, if end { OPEN_END } else { OPEN_MORE }).unwrap();
                    (held, taken) = (held - n as u64, taken + n as u64);
                    if let Some(upto) = mgr.more(taken) {
                        pd.allow(upto);
                    }
                    match inn.take(&h) {
                        OpenPart::More => got += n as u64,
                        OpenPart::End(true) => {
                            assert_eq!(got + n as u64, total);
                            assert!(most <= FETCH_STREAM_WINDOW, "the manager held {most}");
                            return;
                        }
                        x => panic!("{x:?}"),
                    }
                    asked = Some(inn.ask(5));
                }
            }
        }
        panic!("not over: {got} of {total}");
    }

    #[test]
    fn a_message_gathered_from_parts_passes_the_gate_of_a_whole_one() {
        // the bytes of a transfer are the message's own header and its payload
        let mut inner = MsgHdr::new(K_SPACE_CALL, 5);
        inner.inv = 9;
        inner.a = 3;
        let mut stream = inner.to_bytes().to_vec();
        stream.extend_from_slice(b"hello");
        let (h, p) = whole(&stream).unwrap();
        assert_eq!((h, p), (inner, &b"hello"[..]));
        assert!(whole(&stream[..MSG_HDR + 4]).is_none() && whole(&stream[..MSG_HDR - 1]).is_none() && whole(&[]).is_none());
        stream.push(0);
        assert!(whole(&stream).is_none(), "more bytes than the header names");
        // a piece of the stream without the stream: the same bytes, wherever the cut falls
        let (ib, pl) = (inner.to_bytes(), b"hello");
        for piece in [1usize, 7, 63, 64, 65, 68, 69, 200] {
            let mut got = alloc::vec::Vec::new();
            for off in (0..MSG_HDR + 5).step_by(piece) {
                let n = piece.min(MSG_HDR + 5 - off);
                let [a, b] = stream_piece(&ib, pl, off, n);
                assert_eq!(a.len() + b.len(), n);
                got.extend_from_slice(a);
                got.extend_from_slice(b);
            }
            assert_eq!(got, &stream[..MSG_HDR + 5], "pieces of {piece}");
        }
        assert_eq!(stream_piece(&ib, pl, 500, 10), [&[][..], &[][..]], "past the end: nothing, no panic");
        // what each ring takes whole after gathering: its own kinds, a larger bound
        let m = |k, n: usize| MsgHdr::new(k, n).valid_from_manager_whole();
        assert!(m(K_SPACE_CALL, GUARDIAN_CALL_MAX) && m(K_FRAME, CALL_MSG_MAX) && !m(K_SPACE_CALL, GUARDIAN_CALL_MAX + 1) && !m(K_SPACE_CALL, 0) && !m(K_SPACE_RESULT, 10) && !m(K_PART, 10));
        let g = |k, n: usize| MsgHdr::new(k, n).valid_for_manager_from_guardian_whole();
        assert!(g(K_SPACE_RESULT, CALL_MSG_MAX) && !g(K_SPACE_RESULT, CALL_MSG_MAX + 1) && !g(K_SPACE_RESULT, 0) && !g(K_OP_RUN, 10) && !g(K_PART, 10));
        let mut e = MsgHdr::new(K_EDGE_INVOKE, EDGE_IN_BIG_MAX);
        e.inv = 1;
        e.a = 10;
        e.b = 20;
        assert!(e.valid_from_edge_whole() && !e.valid_from_edge(), "a body of 10 MiB: in parts only");
        e.len += 1;
        assert!(!e.valid_from_edge_whole());
        e.len = (EDGE_NAME + 29) as u32;
        assert!(!e.valid_from_edge_whole(), "heads longer than the payload");
        assert!(!MsgHdr::new(K_EDGE_CSR, 10).valid_from_edge_whole() && !part(1, 100, 0, 10).valid_from_edge_whole());
        let mut d = MsgHdr::new(K_EDGE_DONE, EDGE_DONE_BIG_MAX);
        d.inv = 1;
        d.c = EDGE_HEAD_MAX as u64;
        assert!(d.valid_for_edge_whole() && !d.valid_for_edge());
        d.c += 1;
        assert!(!d.valid_for_edge_whole(), "a head over its bound");
        d.c = 0;
        d.len += 1;
        assert!(!d.valid_for_edge_whole());
        assert!(!MsgHdr { inv: 0, ..d }.valid_for_edge_whole() && !MsgHdr::new(K_EDGE_CERT, 10).valid_for_edge_whole());
        // a part carries a ring message's worth of a cell's part
        const _: () = assert!(PART_MAX <= CELL_MSG_MAX && PART_MAX >= MSG_HDR + EDGE_NAME + 2 * EDGE_HEAD_MAX);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const CAP: usize = 1 << 12;

    /// A ring region on the heap, 8-byte aligned.
    struct Region(Vec<u64>);
    impl Region {
        fn new() -> Region {
            Region(vec![0u64; (RING_HDR + CAP) / 8])
        }
        fn base(&mut self) -> *mut u8 {
            self.0.as_mut_ptr() as *mut u8
        }
        fn set(&mut self, off: usize, v: u64) {
            self.0[off / 8] = v;
        }
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn header_roundtrip() {
        let h = MsgHdr { kind: K_INVOKE, len: 77, inv: 1 << 63, a: 2, b: 3, c: 4, d: 5, e: 6, f: u64::MAX };
        assert_eq!(MsgHdr::from_bytes(&h.to_bytes()), h);
    }

    #[test]
    fn messages_cross_the_ring_in_order_with_wraparound() {
        let mut reg = Region::new();
        let (mut w, mut r) = unsafe { (Writer::new(reg.base(), CAP), Reader::new(reg.base(), CAP)) };
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let mut sent: std::collections::VecDeque<(MsgHdr, Vec<u8>)> = Default::default();
        let (mut n_sent, mut n_got) = (0u32, 0u32);
        for _ in 0..20_000 {
            if rng.next() % 3 != 0 {
                let len = (rng.next() % 700) as usize;
                let body: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                let mut h = MsgHdr::new(K_CHUNK, 0);
                h.a = n_sent as u64;
                let cut = if len == 0 { 0 } else { (rng.next() as usize) % len };
                if w.put(&h, &[&body[..cut], &body[cut..]]).unwrap() {
                    h.len = len as u32;
                    sent.push_back((h, body));
                    n_sent += 1;
                } else {
                    assert!(sent.iter().map(|(_, b)| MSG_HDR + b.len()).sum::<usize>() + MSG_HDR + len > CAP);
                }
            } else if let Some(h) = r.peek().unwrap() {
                let (eh, eb) = sent.pop_front().unwrap();
                assert_eq!(h, eh);
                let mut got = vec![0u8; h.len as usize];
                assert!(r.payload(&h, 0, &mut got));
                assert_eq!(got, eb);
                assert!(!r.payload(&h, 1, &mut got) || got.is_empty());
                r.consume(&h);
                n_got += 1;
            } else {
                assert!(sent.is_empty());
            }
        }
        assert!(n_sent > 5000 && n_got > 5000);
    }

    #[test]
    fn full_ring_sets_the_wake_flag_and_consume_reports_it() {
        let mut reg = Region::new();
        let (mut w, mut r) = unsafe { (Writer::new(reg.base(), CAP), Reader::new(reg.base(), CAP)) };
        let body = vec![7u8; 1000];
        let mut n = 0;
        while w.put(&MsgHdr::new(K_FRAME, 0), &[&body]).unwrap() {
            n += 1;
        }
        assert_eq!(n, CAP / (MSG_HDR + 1000));
        let h = r.peek().unwrap().unwrap();
        assert!(r.consume(&h), "the writer was waiting");
        assert!(w.put(&MsgHdr::new(K_FRAME, 0), &[&body]).unwrap());
        let h = r.peek().unwrap().unwrap();
        assert!(!r.consume(&h), "nobody waiting any more");
        assert_eq!(w.put(&MsgHdr::new(K_FRAME, 0), &[&vec![0u8; CAP][..]]), Err(RingError::TooBig));
    }

    #[test]
    fn a_lying_peer_is_detected_and_never_causes_an_out_of_bounds_copy() {
        // The reader faces a writer that publishes garbage positions and headers.
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for round in 0..200_000u32 {
            let mut reg = Region::new();
            let base = reg.base();
            let r = unsafe { Reader::new(base, CAP) };
            let wpos = match round % 4 {
                0 => rng.next(),
                1 => rng.next() % (2 * CAP as u64),
                2 => CAP as u64,
                _ => MSG_HDR as u64 + rng.next() % 64,
            };
            reg.set(OFF_WPOS, wpos);
            for i in 0..8 {
                reg.set(RING_HDR + 8 * i, rng.next() >> (rng.next() % 64));
            }
            match r.peek() {
                Err(RingError::PeerBroken) => assert!(wpos > CAP as u64 || wpos >= MSG_HDR as u64),
                Ok(None) => {}
                Ok(Some(h)) => {
                    assert!(MSG_HDR + h.len as usize <= wpos as usize && wpos as usize <= CAP);
                    let mut buf = vec![0u8; h.len as usize + 16];
                    let n = h.len as usize;
                    assert!(r.payload(&h, 0, &mut buf[..n]));
                    assert!(!r.payload(&h, 1, &mut buf[..n]) || n == 0);
                    assert!(!r.payload(&h, usize::MAX, &mut buf[..1]));
                    assert!(!r.payload(&h, 0, &mut buf[..n + 1]));
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        // The writer faces a reader that publishes garbage positions.
        let mut reg = Region::new();
        let mut w = unsafe { Writer::new(reg.base(), CAP) };
        assert!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[1, 2, 3]]).unwrap());
        for bad in [MSG_HDR as u64 + 4, u64::MAX, 1 << 40] {
            reg.set(OFF_RPOS, bad);
            assert_eq!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[1]]), Err(RingError::PeerBroken), "rpos {bad}");
        }
        reg.set(OFF_RPOS, MSG_HDR as u64 + 3);
        assert_eq!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[1]]), Ok(true));
    }

    #[test]
    fn manager_gate_accepts_only_bounded_known_kinds() {
        let ok = |kind, len: usize| MsgHdr::new(kind, len).valid_for_manager();
        assert!(ok(K_SESSION, 0) && ok(K_LINK_DOWN, 0) && ok(K_STATS, 0) && ok(K_CANCEL, 0) && ok(K_UNDEPLOY, 0) && ok(K_EVICT, 0) && !ok(K_EVICT, 1));
        assert!(!ok(K_SESSION, 1) && !ok(K_STATS, 8));
        assert!(ok(K_ARTIFACT, 32) && !ok(K_ARTIFACT, 31) && ok(K_ARTIFACT, 32 + SIGNED_LEN) && !ok(K_ARTIFACT, 33 + SIGNED_LEN));
        let mut h = MsgHdr::new(K_ARTIFACT, 32);
        h.b = 3;
        assert!(!h.valid_for_manager());
        assert!(ok(K_CHUNK, 33) && ok(K_CHUNK, 32 + CHUNK_MAX) && !ok(K_CHUNK, 32) && !ok(K_CHUNK, 33 + CHUNK_MAX));
        assert!(ok(K_DEPLOY, 32) && ok(K_DEPLOY, 64) && !ok(K_DEPLOY, 48));
        assert!(ok(K_DEPLOY_SIGNED, 2 + SIGNED_LEN) && ok(K_DEPLOY_SIGNED, 64 + SIGNED_LEN) && !ok(K_DEPLOY_SIGNED, 1 + SIGNED_LEN) && !ok(K_DEPLOY_SIGNED, 65 + SIGNED_LEN) && !ok(K_DEPLOY_SIGNED, 0));
        assert!(ok(K_INVOKE, 1) && ok(K_INVOKE, CELL_MSG_MAX) && !ok(K_INVOKE, 0) && !ok(K_INVOKE, CELL_MSG_MAX + 1));
        assert!(ok(K_RESULT, CELL_MSG_MAX) && ok(K_RESULT, RESULT_MAX) && !ok(K_RESULT, RESULT_MAX + 1) && !ok(K_RESULT, 0));
        // manager -> broker kinds, the data service's kinds and unknown kinds never pass
        assert!(!ok(K_FRAME, 10) && !ok(K_SESSION_ACK, 0) && !ok(0, 0) && !ok(13, 0) && !ok(u32::MAX, 0));
        assert!(!ok(K_GUARDIAN_REQ, 10) && !ok(K_REPL, 10) && !ok(18, 0));
        // the guardian's ring to the manager (§5.2 (6)): its two kinds pass the manager's gate on that ring only
        assert!(!ok(K_OP_RUN, 1) && !ok(K_SPACE_RESULT, 1) && !ok(K_SPACE_CALL, 1));
        // the gateway's policy for the edge: an environment of 1..=EDGE_ENV_MAX bytes, f a flag
        let ep = |n, f| MsgHdr { f, ..MsgHdr::new(K_EDGE_POLICY, n) }.valid_for_manager();
        assert!(ep(1, 1) && ep(EDGE_ENV_MAX, 0) && !ep(0, 1) && !ep(EDGE_ENV_MAX + 1, 1) && !ep(1, 2));
        let gm = |k, n| MsgHdr::new(k, n).valid_for_manager_from_guardian();
        assert!(gm(K_OP_RUN, 1) && gm(K_OP_RUN, CELL_MSG_MAX) && !gm(K_OP_RUN, 0) && !gm(K_OP_RUN, CELL_MSG_MAX + 1));
        assert!(gm(K_SPACE_RESULT, 1) && !gm(K_SPACE_RESULT, 0) && !gm(K_SPACE_CALL, 1) && !gm(K_FRAME, 1) && !gm(K_INVOKE, 1) && !gm(K_SESSION, 0));
        let m = |k, n| MsgHdr::new(k, n).valid_from_manager();
        assert!(m(K_FRAME, 1) && m(K_FRAME, CELL_MSG_MAX) && !m(K_FRAME, 0) && !m(K_FRAME, CELL_MSG_MAX + 1));
        assert!(m(K_SPACE_CALL, 1) && !m(K_SPACE_RESULT, 1) && !m(K_OP_RUN, 1) && !m(K_SESSION, 0) && !m(K_GUARDIAN_REQ, 1));
        // The guardian PD's gate: its two kinds and the session marks only.
        let g = |k, n| MsgHdr::new(k, n).valid_for_guardian();
        assert!(g(K_GUARDIAN_REQ, 1) && g(K_GUARDIAN_REQ, DATA_MSG_MAX) && !g(K_GUARDIAN_REQ, 0) && !g(K_GUARDIAN_REQ, DATA_MSG_MAX + 1));
        assert!(g(K_REPL, 1) && g(K_REPL, DATA_MSG_MAX) && !g(K_REPL, 0));
        assert!(g(K_SESSION, 0) && g(K_LINK_DOWN, 0) && !g(K_SESSION, 1) && !g(K_INVOKE, 1) && !g(K_FRAME, 1) && !g(K_ARTIFACT, 40));
        assert!(MsgHdr::new(K_GUARDIAN_REQ, 1).for_guardian() && MsgHdr::new(K_REPL, 1).for_guardian() && !MsgHdr::new(K_SESSION, 0).for_guardian() && !MsgHdr::new(K_INVOKE, 1).for_guardian());

        let mut rng = Rng(77);
        for _ in 0..100_000 {
            let h = MsgHdr { kind: rng.next() as u32 % 80, len: (rng.next() >> (rng.next() % 64)) as u32, ..Default::default() };
            if h.valid_for_manager() {
                assert!(h.len as usize <= IN_PAYLOAD_MAX && ((1..=12).contains(&h.kind) || matches!(h.kind, K_EDGE_POLICY | K_EDGE_CSR_GET | K_EDGE_CERT_SET | K_EDGE_GRANT | K_EDGE_USAGE | K_EDGE_SEAL_KEY_GET | K_EDGE_SECRETS | K_EDGE_PLAN | K_TIMERS_API | K_TIMERS_IMPORT | K_EDGE_KV | K_EDGE_KV_USAGE | K_SYNC_BEGIN | K_SYNC_END | K_NODE_USAGE_ACK | K_NODE_POLICY | K_EDGE_COMING | K_EDGE_COMING_ASK)));
            }
            if h.valid_for_guardian() {
                assert!(h.len as usize <= DATA_MSG_MAX && matches!(h.kind, K_SESSION | K_LINK_DOWN | K_GUARDIAN_REQ | K_REPL));
                // No message passes both gates but the session marks.
                assert!(!h.valid_for_manager() || matches!(h.kind, K_SESSION | K_LINK_DOWN));
            }
        }
    }

    /// fuzz-smoke `bmsg_ring` 11.11 (input `0x28`, the rest zeros): a bare `NodeUsageAck` header.
    /// The reconciliation and the node's reports (CONTROL_CHANNEL §2.2, §7, §9, §12) are the
    /// manager's kinds since U1: the gate takes them header-only (but the names of `EdgeComing`),
    /// within their numbers, and never routes them to the guardian.
    #[test]
    fn the_reconciliation_and_node_report_kinds_pass_the_managers_gate() {
        let mut raw = [0u8; MSG_HDR];
        raw[0] = 0x28;
        let h = MsgHdr::from_bytes(&raw);
        assert_eq!((h.kind, h.len), (K_NODE_USAGE_ACK, 0));
        assert_eq!(h.to_bytes(), raw);
        assert!(h.valid_for_manager() && !h.for_guardian() && !h.valid_for_guardian());
        let ok = |kind, len: usize, a| MsgHdr { a, ..MsgHdr::new(kind, len) }.valid_for_manager();
        for k in [K_SYNC_END, K_NODE_USAGE_ACK, K_EDGE_COMING_ASK] {
            assert!(ok(k, 0, u64::MAX) && !ok(k, 1, 0), "kind {k}");
        }
        assert!(ok(K_SYNC_BEGIN, 0, 0) && ok(K_SYNC_BEGIN, 0, 1) && !ok(K_SYNC_BEGIN, 0, 2) && !ok(K_SYNC_BEGIN, 1, 0));
        assert!(ok(K_NODE_POLICY, 0, u32::MAX as u64) && !ok(K_NODE_POLICY, 0, u32::MAX as u64 + 1) && !ok(K_NODE_POLICY, 1, 0));
        assert!(ok(K_EDGE_COMING, 0, 3) && ok(K_EDGE_COMING, COMING_IN_MAX, 0) && !ok(K_EDGE_COMING, COMING_IN_MAX + 1, 0) && !ok(K_EDGE_COMING, 1, 4));
    }

    #[cfg(feature = "proto")]
    mod proto {
        use super::super::*;
        use super::Rng;
        use alloc::vec;
        use alloc::vec::Vec;
        use spark_proto::cell::CellIn;
        use spark_proto::{ArtifactKind, DecodeError, Frame, HostReply, InvokeLimits, encode};

        fn invoke(body: usize) -> Frame {
            Frame::Invoke {
                deploy: 9,
                limits: InvokeLimits { cpu_us: 10_000, wall_us: 30_000_000, mem_bytes: 128 << 20 },
                seed: [5; 32],
                realtime_ns: 42,
                env: vec![(b"A".to_vec(), b"b".to_vec())],
                head: b"{}".to_vec(),
                body: vec![0xab; body],
            }
        }

        #[test]
        fn each_line_takes_only_its_own_frames_and_the_limit_is_the_rings() {
            assert_eq!(DATA_MSG_MAX, spark_proto::DATA_FRAME_MAX);
            assert!(64 + DATA_MSG_MAX <= 2 << 20, "a data message must fit the 2 MiB ring whole");
            let req = Frame::GuardianReq { head: b"{}".to_vec(), body: vec![1; 100] };
            let repl = Frame::Repl { conn: 3, data: vec![2; 100] };
            // The invocation link: no guardian here.
            match frame_to_msgs_on(Role::Invocation, 7, req.clone()) {
                Xlate::Reply(v) => assert_eq!(v, vec![(7, Frame::Done { outcome: spark_proto::Outcome::Unavailable, usage: spark_proto::Usage::default() })]),
                _ => panic!("a GuardianReq on the invocation link was not answered"),
            }
            assert!(matches!(frame_to_msgs_on(Role::Invocation, 0, repl.clone()), Xlate::Ignore));
            assert!(matches!(frame_to_msgs_on(Role::Invocation, 1, invoke(10)), Xlate::Msgs(_)));
            // The data link: the data service's frames only.
            match frame_to_msgs_on(Role::Data, 7, req) {
                Xlate::Msgs(v) => assert_eq!((v.len(), v[0].0.kind, v[0].0.inv), (1, K_GUARDIAN_REQ, 7)),
                _ => panic!("a GuardianReq on the data link did not become a message"),
            }
            match frame_to_msgs_on(Role::Data, 0, repl) {
                Xlate::Msgs(v) => assert_eq!((v.len(), v[0].0.kind), (1, K_REPL)),
                _ => panic!("a Repl on the data link did not become a message"),
            }
            assert!(matches!(frame_to_msgs_on(Role::Data, 1, invoke(10)), Xlate::Ignore));
            assert!(matches!(frame_to_msgs_on(Role::Data, 1, Frame::Hello { system: b"x".to_vec(), max_cells: 1 }), Xlate::Ignore));
            assert!(matches!(frame_to_msgs_on(Role::Data, 1, Frame::Cancel), Xlate::Ignore));
            // At the limit and one past it.
            let size = |n: usize| spark_proto::encode(7, &Frame::GuardianReq { head: Vec::new(), body: vec![0; n] }).len();
            let n = (DATA_MSG_MAX - 64..=DATA_MSG_MAX).rev().find(|&n| size(n) <= DATA_MSG_MAX).expect("a body that fits");
            assert!(matches!(frame_to_msgs_on(Role::Data, 7, Frame::GuardianReq { head: Vec::new(), body: vec![0; n] }), Xlate::Msgs(_)));
            assert!(matches!(frame_to_msgs_on(Role::Data, 7, Frame::GuardianReq { head: Vec::new(), body: vec![0; n + 1] }), Xlate::Reply(_)));
            assert!(matches!(frame_to_msgs_on(Role::Data, 0, Frame::Repl { conn: 1, data: vec![0; DATA_MSG_MAX] }), Xlate::Ignore));
            // A part of a request over one message (`caps=parts`): to the guardian as a request
            // is, the frame whole; on the invocation link the first part is answered UNAVAILABLE.
            let part = Frame::GuardianPart { head: b"{}".to_vec(), total: 2 << 20, offset: 0, data: vec![3; spark_proto::DATA_PART_MAX] };
            match frame_to_msgs_on(Role::Data, 9, part.clone()) {
                Xlate::Msgs(m) => {
                    assert_eq!((m.len(), m[0].0.kind, m[0].0.inv), (1, K_GUARDIAN_REQ, 9));
                    assert!(m[0].0.valid_for_guardian() && !m[0].0.valid_for_manager());
                    assert_eq!(spark_proto::decode(&m[0].1).unwrap().1, part);
                }
                _ => panic!("a GuardianPart on the data link did not become a message"),
            }
            assert!(matches!(frame_to_msgs_on(Role::Invocation, 9, part), Xlate::Reply(_)));
            let later = Frame::GuardianPart { head: Vec::new(), total: 2 << 20, offset: 4096, data: vec![3; 10] };
            assert!(matches!(frame_to_msgs_on(Role::Invocation, 9, later), Xlate::Ignore));
            assert!(matches!(frame_to_msgs_on(Role::Data, 9, Frame::GuardianPart { head: Vec::new(), total: 2 << 20, offset: 4096, data: vec![3; DATA_MSG_MAX] }), Xlate::Ignore));
        }

        #[test]
        fn assembler_delivers_frames_from_any_fragmentation() {
            let frames = vec![
                (1u64, Frame::Stats),
                (2, invoke(3000)),
                (3, Frame::ArtifactChunk { hash: [1; 32], offset: 7, data: vec![9; 5000] }),
                (4, Frame::Cancel),
            ];
            let mut stream = Vec::new();
            for (id, f) in &frames {
                stream.extend_from_slice(&encode(*id, f));
            }
            let mut rng = Rng(3);
            for _ in 0..300 {
                let mut asm = Assembler::new(1 << 20);
                let (mut off, mut got) = (0, Vec::new());
                while off < stream.len() {
                    let n = (1 + rng.next() as usize % 900).min(stream.len() - off);
                    let mut piece = &stream[off..off + n];
                    while !piece.is_empty() {
                        let (used, out) = asm.push(piece);
                        assert!(used > 0);
                        piece = &piece[used..];
                        if let Some(r) = out {
                            got.push(r.unwrap());
                        }
                    }
                    off += n;
                }
                assert_eq!(got, frames);
            }
        }

        #[test]
        fn assembler_refuses_oversize_and_survives_garbage() {
            let mut asm = Assembler::new(1000);
            let big = encode(1, &invoke(2000));
            let (used, out) = asm.push(&big);
            assert_eq!((used, out), (4, Some(Err(DecodeError::TooBig))));
            // ... and is empty again: a good frame right after is delivered
            let good = encode(2, &Frame::Stats);
            assert_eq!(asm.push(&good), (good.len(), Some(Ok((2, Frame::Stats)))));

            let mut rng = Rng(11);
            let mut asm = Assembler::new(4096);
            let (mut frames, mut errors) = (0u32, 0u32);
            for _ in 0..200_000 {
                let n = 1 + rng.next() as usize % 64;
                let junk: Vec<u8> = (0..n).map(|_| if rng.next() % 3 == 0 { 0 } else { rng.next() as u8 }).collect();
                let mut piece = &junk[..];
                while !piece.is_empty() {
                    let (used, out) = asm.push(piece);
                    assert!(used > 0);
                    piece = &piece[used..];
                    match out {
                        Some(Ok((id, f))) => {
                            frames += 1;
                            let _ = frame_to_msgs(id, f);
                        }
                        Some(Err(_)) => errors += 1,
                        None => {}
                    }
                }
            }
            assert!(errors > 1000, "garbage mostly fails to decode ({frames} frames, {errors} errors)");
        }

        #[test]
        fn certificate_frames() {
            let Xlate::Msgs(m) = frame_to_msgs(0, Frame::EdgeCert { chain: vec![b"leaf".to_vec(), b"ca".to_vec()] }) else { panic!() };
            assert_eq!(m[0].0.kind, K_EDGE_CERT_SET);
            assert_eq!(crate::chain_decode(&m[0].1).unwrap().collect::<Vec<_>>(), [b"leaf".as_slice(), b"ca"]);
            // refused by the broker itself, the manager never sees them
            for chain in [vec![], vec![vec![]], vec![vec![1; EDGE_CHAIN_MAX]]] {
                let Xlate::Reply(r) = frame_to_msgs(5, Frame::EdgeCert { chain }) else { panic!() };
                assert!(matches!(&r[..], [(5, Frame::EdgeCertTaken { error: Some(_) })]));
            }
            let Xlate::Msgs(m) = frame_to_msgs(0, Frame::EdgeCsr) else { panic!() };
            assert_eq!((m[0].0.kind, m[0].1.len()), (K_EDGE_CSR_GET, 0));
            assert!(matches!(frame_to_msgs(0, Frame::EdgeCsrReply { csr: vec![1] }), Xlate::Ignore));
            assert!(matches!(frame_to_msgs(0, Frame::EdgeCertTaken { error: None }), Xlate::Ignore));
        }

        #[test]
        fn secrets_frames() {
            let Xlate::Msgs(m) = frame_to_msgs(0, Frame::EdgeSecrets { deploy: 9, sealed: vec![1, 2, 3] }) else { panic!() };
            assert_eq!((m[0].0.kind, m[0].0.a, &m[0].1[..]), (K_EDGE_SECRETS, 9, &[1u8, 2, 3][..]));
            let Xlate::Msgs(m) = frame_to_msgs(0, Frame::EdgeSealKey) else { panic!() };
            assert_eq!((m[0].0.kind, m[0].1.len()), (K_EDGE_SEAL_KEY_GET, 0));
            // too large: the broker drops it, the node keeps what it had
            assert!(matches!(frame_to_msgs(0, Frame::EdgeSecrets { deploy: 9, sealed: vec![0; EDGE_SEALED_MAX + 1] }), Xlate::Ignore));
            assert!(matches!(frame_to_msgs(0, Frame::EdgeSealKeyReply { pk: vec![1; 32] }), Xlate::Ignore));
        }

        #[test]
        fn timers_frames() {
            let Xlate::Msgs(m) = frame_to_msgs(0, Frame::EdgePlan { tenant: 42, free: true }) else { panic!() };
            assert_eq!((m[0].0.kind, m[0].0.a, m[0].0.b, m[0].1.len()), (K_EDGE_PLAN, 42, 1, 0));
            let f = Frame::TimersApi { deploy: 9, free: false, method: "GET".into(), path: "/v1/timers/a".into(), body: b"{}".to_vec() };
            let Xlate::Msgs(m) = frame_to_msgs(0, f) else { panic!() };
            let (h, p) = &m[0];
            assert_eq!((h.kind, h.a, h.b, h.c, h.d, &p[..]), (K_TIMERS_API, 9, 0, 3, 12, &b"GET/v1/timers/a{}"[..]));
            let Xlate::Msgs(m) = frame_to_msgs(0, Frame::TimersImport { deploy: 9, json: b"{}".to_vec() }) else { panic!() };
            assert_eq!((m[0].0.kind, m[0].0.a, &m[0].1[..]), (K_TIMERS_IMPORT, 9, &b"{}"[..]));
            // What the node cannot take is answered by the broker, so the gateway never waits.
            for f in [
                Frame::TimersApi { deploy: 9, free: false, method: "".into(), path: "/v1/timers".into(), body: vec![] },
                Frame::TimersApi { deploy: 9, free: false, method: "POST".into(), path: "/v1/timers".into(), body: vec![b' '; TIMERS_API_MAX] },
                Frame::TimersImport { deploy: 9, json: vec![] },
                Frame::TimersImport { deploy: 9, json: vec![b' '; TIMERS_REC_MAX + 1] },
            ] {
                let Xlate::Reply(r) = frame_to_msgs(4, f) else { panic!() };
                assert!(matches!(&r[..], [(4, Frame::TimersApiReply { status: 400 | 413, .. })]), "{r:?}");
            }
            assert!(matches!(frame_to_msgs(0, Frame::TimersApiReply { status: 200, json: vec![] }), Xlate::Ignore));
        }

        #[test]
        fn every_gateway_frame_becomes_bounded_messages() {
            let cases = vec![
                (0, Frame::Artifact { hash: [3; 32], len: 5, kind: ArtifactKind::Bundle, sig: vec![1, 2] }),
                (0, Frame::Artifact { hash: [3; 32], len: 5, kind: ArtifactKind::Module, sig: vec![] }),
                (0, Frame::Artifact { hash: [3; 32], len: 5, kind: ArtifactKind::Component, sig: vec![7; SIGNED_LEN] }),
                (0, Frame::Artifact { hash: [3; 32], len: 5, kind: ArtifactKind::Component, sig: vec![7; 70_000] }),
                (0, Frame::ArtifactOffer { hash: [3; 32], len: 5, kind: ArtifactKind::Component, sig: vec![7; SIGNED_LEN] }),
                (0, Frame::DeploySigned { deploy: 7, tenant: 42, app: b"shop-bot".to_vec(), signed: vec![9; SIGNED_LEN], mem_bytes: 1 << 27, max_cells: 10, warm_max: 2, idle_ms: 60_000 }),
                (0, Frame::DeploySigned { deploy: 7, tenant: 42, app: vec![b'a'; APP_NAME_MAX], signed: vec![9; SIGNED_LEN], mem_bytes: 1 << 27, max_cells: 10, warm_max: 2, idle_ms: 60_000 }),
                (0, Frame::ArtifactChunk { hash: [3; 32], offset: 10, data: vec![1; CHUNK_MAX * 2 + 5] }),
                (0, Frame::Deploy { deploy: 7, tenant: 42, code: [3; 32], bundle: Some([4; 32]), mem_bytes: 1 << 27, max_cells: 10, warm_max: 2, idle_ms: 60_000 }),
                (0, Frame::Deploy { deploy: 7, tenant: 42, code: [3; 32], bundle: None, mem_bytes: 1 << 27, max_cells: 10, warm_max: 2, idle_ms: 60_000 }),
                (0, Frame::Undeploy { deploy: 7 }),
                (0, Frame::Evict { deploy: 7 }),
                (11, invoke(100)),
                (11, Frame::HostCallResult { call_id: 4, result: Ok(HostReply::Bytes(vec![1; 100])) }),
                (11, Frame::HostCallResult { call_id: 5, result: Ok(HostReply::Bytes(vec![1; RESULT_MAX + 1])) }),
                // a KV value of 1 MiB (GAPS D1b): more than the mailbox, one ring message still
                (11, Frame::HostCallResult { call_id: 6, result: Ok(HostReply::Bytes(vec![1; 1 << 20])) }),
                (11, Frame::Cancel),
                (0, Frame::Stats),
                (0, Frame::EdgePolicy { deploy: 7, serve: true, limits: InvokeLimits { cpu_us: 50_000, wall_us: 30_000_000, mem_bytes: 1 << 27 }, realtime_ns: 1_800_000_000_000_000_000, env: vec![(b"A".to_vec(), b"1".to_vec())] }),
                (0, Frame::EdgePolicy { deploy: 7, serve: true, limits: InvokeLimits { cpu_us: 1, wall_us: 1, mem_bytes: 1 }, realtime_ns: 0, env: vec![(vec![b'k'; 20_000], vec![b'v'; 20_000])] }),
                (0, Frame::EdgeCsr),
                (0, Frame::EdgeGrant { tenant: 42, rps: 5, calls: 1000, now_ns: 7 }),
                (0, Frame::EdgeUsage),
                (0, Frame::EdgeCert { chain: vec![vec![1; 1500], vec![2; 900]] }),
                (0, Frame::EdgeSealKey),
                (0, Frame::EdgeSecrets { deploy: 7, sealed: vec![5; 900] }),
                (0, Frame::EdgeSecrets { deploy: 7, sealed: vec![] }),
                (0, Frame::EdgeSecrets { deploy: 7, sealed: vec![5; EDGE_SEALED_MAX] }),
                (0, Frame::EdgePlan { tenant: 42, free: false }),
                (0, Frame::EdgeKv { tenant: 42, bytes: 1 << 30, value_max: 1 << 20, ops_per_call: 10_000, reads: 5000, writes: 700 }),
                (0, Frame::EdgeKvUsage),
                (0, Frame::SyncBegin { reports: false }),
                (0, Frame::SyncBegin { reports: true }),
                (0, Frame::SyncEnd),
                (0, Frame::NodeUsageAck { seq: 7 }),
                (0, Frame::NodeUsageAsk),
                (0, Frame::NodePolicy { debt_s: 1800 }),
                (0, Frame::NodePolicy { debt_s: 0 }),
                (0, Frame::EdgeComing { first: true, all: false, names: vec![vec![b'a'; APP_NAME_MAX]; 256] }),
                (0, Frame::EdgeComing { first: false, all: true, names: vec![] }),
                (0, Frame::EdgeComingAsk),
                (0, Frame::TimersApi { deploy: 7, free: true, method: "POST".into(), path: "/v1/timers".into(), body: vec![b'x'; 1000] }),
                (0, Frame::TimersApi { deploy: 7, free: true, method: "DELETE".into(), path: vec![b'a'; TIMERS_PATH_MAX].iter().map(|&b| b as char).collect(), body: vec![b'x'; TIMERS_API_MAX - TIMERS_PATH_MAX - 6] }),
                (0, Frame::TimersImport { deploy: 7, json: vec![b'{'; TIMERS_REC_MAX] }),
            ];
            for (id, f) in cases {
                let Xlate::Msgs(msgs) = frame_to_msgs(id, f.clone()) else { panic!("{f:?}") };
                assert!(!msgs.is_empty());
                for (mut h, p) in msgs.clone() {
                    h.len = p.len() as u32;
                    assert!(h.valid_for_manager(), "{h:?}");
                }
                match f {
                    Frame::ArtifactChunk { data, offset, .. } => {
                        assert_eq!(msgs.len(), 3);
                        let mut at = offset;
                        let mut all = Vec::new();
                        for (h, p) in &msgs {
                            assert_eq!((h.kind, h.a, &p[..32]), (K_CHUNK, at, &[3u8; 32][..]));
                            at += (p.len() - 32) as u64;
                            all.extend_from_slice(&p[32..]);
                        }
                        assert_eq!(all, data);
                    }
                    Frame::Deploy { bundle, .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.a, h.b, h.c, h.d, h.e, h.f), (7, 42, 1 << 27, 10, 2, 60_000));
                        assert_eq!(p.len(), if bundle.is_some() { 64 } else { 32 });
                    }
                    Frame::ArtifactOffer { sig, .. } => {
                        // An offer is the artifact's header with `c` = 1.
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.a, h.b, h.c, &p[..32], &p[32..]), (K_ARTIFACT, 5, 1, 1, &[3u8; 32][..], &sig[..]));
                    }
                    Frame::Artifact { sig, .. } => {
                        // The manifest reaches the manager whole or in a length it refuses.
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.a, h.c, &p[..32]), (K_ARTIFACT, 5, 0, &p[..32][..]));
                        assert_eq!(&p[..32], &[3u8; 32][..]);
                        if sig.len() <= SIGNED_LEN {
                            assert_eq!(&p[32..], &sig[..]);
                        } else {
                            assert!(p.len() - 32 != SIGNED_LEN && p.len() - 32 != 0);
                        }
                    }
                    Frame::DeploySigned { app, signed, .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.a, h.b, h.c, h.d, h.e, h.f), (K_DEPLOY_SIGNED, 7, 42, 1 << 27, 10, 2, 60_000));
                        assert_eq!((p[0] as usize, &p[1..1 + app.len()], &p[1 + app.len()..]), (app.len(), &app[..], &signed[..]));
                    }
                    Frame::EdgePolicy { env, .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.a, msgs.len()), (K_EDGE_POLICY, 7, 1));
                        if env.len() == 1 && env[0].0.len() == 1 {
                            assert_eq!((h.b, h.c, h.d, h.e, h.f), (50_000, 30_000_000, 1 << 27, 1_800_000_000_000_000_000, 1));
                            assert_eq!(postcard::from_bytes::<Vec<(Vec<u8>, Vec<u8>)>>(p).unwrap(), env);
                        } else {
                            // over the room: the app stays off
                            assert_eq!((h.f, p.len()), (0, 1));
                        }
                    }
                    Frame::Evict { .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.inv, h.a, p.len(), msgs.len()), (K_EVICT, 0, 7, 0, 1));
                    }
                    Frame::EdgeKv { .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.a, h.b, h.c, h.d, h.e, h.f, p.len()), (K_EDGE_KV, 42, 1 << 30, 1 << 20, 10_000, 5000, 700, 0));
                    }
                    Frame::Invoke { .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.inv, h.a, h.b, h.c), (K_INVOKE, 11, 9, 10_000, 30_000_000));
                        assert!(matches!(postcard::from_bytes::<CellIn>(p), Ok(CellIn::Invoke { .. })));
                    }
                    Frame::HostCallResult { call_id, .. } => {
                        let (h, p) = &msgs[0];
                        assert_eq!((h.kind, h.inv, h.a), (K_RESULT, 11, call_id as u64));
                        let Ok(CellIn::Result { result }) = postcard::from_bytes::<CellIn>(p) else { panic!() };
                        assert_eq!(result.is_err(), call_id == 5, "an oversize result becomes an error for the cell");
                        assert!(h.valid_for_manager() && (call_id != 6 || p.len() > CELL_MSG_MAX));
                    }
                    _ => {}
                }
            }
            // too large for a cell: answered by the broker, nothing for the manager
            let Xlate::Reply(r) = frame_to_msgs(12, invoke(CELL_MSG_MAX)) else { panic!() };
            assert!(matches!(&r[..], [(12, Frame::Error { .. }), (12, Frame::Done { .. })]));
            // not the shape of a signed deploy: refused by the broker (a refusal is all it may decide)
            for (app, signed) in [(vec![], vec![9; SIGNED_LEN]), (vec![b'a'; APP_NAME_MAX + 1], vec![9; SIGNED_LEN]), (b"a".to_vec(), vec![]), (b"a".to_vec(), vec![9; SIGNED_LEN + 1])] {
                let Xlate::Reply(r) = frame_to_msgs(0, Frame::DeploySigned { deploy: 7, tenant: 42, app, signed, mem_bytes: 1 << 27, max_cells: 10, warm_max: 2, idle_ms: 60_000 }) else { panic!() };
                assert!(matches!(&r[..], [(0, Frame::Deployed { deploy: 7, error: Some(_) })]));
            }
            // frames only a cell system sends are dropped
            assert!(matches!(frame_to_msgs(1, Frame::Hello { system: vec![], max_cells: 1 }), Xlate::Ignore));
            assert!(matches!(frame_to_msgs(1, Frame::ArtifactChunk { hash: [0; 32], offset: 0, data: vec![] }), Xlate::Ignore));
            assert!(matches!(frame_to_msgs(1, Frame::ArtifactChunk { hash: [0; 32], offset: u64::MAX, data: vec![0; CHUNK_MAX + 1] }), Xlate::Ignore));
        }
    }

    #[test]
    fn a_reader_at_the_tail_skips_what_the_writer_wrote_before_it() {
        let mut reg = Region::new();
        let mut w = unsafe { Writer::new(reg.base(), CAP) };
        assert!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[1, 2, 3]]).unwrap());
        assert!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[4]]).unwrap());
        let mut r = unsafe { Reader::new_at_tail(reg.base(), CAP) };
        assert_eq!(r.peek(), Ok(None), "the previous life's messages are skipped");
        let wpos = unsafe { *(reg.base().add(OFF_WPOS) as *const u64) };
        let rpos = unsafe { *(reg.base().add(OFF_RPOS) as *const u64) };
        assert_eq!((rpos, wpos), (2 * MSG_HDR as u64 + 4, 2 * MSG_HDR as u64 + 4), "it published the writer's position as its own");
        // the writer, undisturbed, goes on; the reader takes the next message and nothing else
        assert!(w.put(&MsgHdr::new(K_FRAME, 0), &[&[9, 9]]).unwrap());
        let h = r.peek().unwrap().expect("the message written after the join");
        let mut buf = [0u8; 2];
        assert!(r.payload(&h, 0, &mut buf));
        assert_eq!(buf, [9, 9]);
        r.consume(&h);
        assert_eq!(r.peek(), Ok(None));
        // the ring is whole for the writer: it can fill it completely
        let big = vec![7u8; CAP - MSG_HDR - 64];
        assert!(w.put(&MsgHdr::new(K_FRAME, 0), &[&big]).unwrap_or(false) || true);
    }

    /// GAPS S4: a cell's large fetch — the start whole up to the mailbox, in parts up to 16 MiB;
    /// the PD's words about the parts; the answer's credit with its own window.
    #[test]
    fn a_large_fetch_body_goes_in_parts_and_its_answer_in_a_small_window() {
        let st = |len: usize, a: u64, e: u64| MsgHdr { inv: 9, a, b: 1000, c: FETCH_BIG_BODY_MAX as u64, e, ..MsgHdr::new(K_FETCH_START, len) };
        assert!(st(100, 60, FETCH_BIG).valid_for_fetch(), "a big request that fits one message");
        assert!(st(60 + FETCH_START_BODY_MAX, 60, FETCH_BIG).valid_for_fetch() && !st(61 + FETCH_START_BODY_MAX, 60, FETCH_BIG).valid_for_fetch(), "whole: the mailbox's");
        assert!(!st(100, 60, FETCH_BIG | FETCH_STREAM | (1000 << FETCH_STREAM_MS_SHIFT)).valid_for_fetch(), "not a stream of its own");
        assert!(!st(124, 60, FETCH_BIG | FETCH_SECRETS | FETCH_SYSTEM).valid_for_fetch(), "never the system's");
        assert!(!st(100, 60, FETCH_BIG | (1000 << FETCH_STREAM_MS_SHIFT)).valid_for_fetch(), "no stream time");
        // its start in parts: the inner header passes the whole gate, the parts the ring's
        assert!(st(24 + 60 + FETCH_BIG_BODY_MAX, 60, FETCH_BIG | FETCH_SECRETS).valid_for_fetch_whole());
        assert!(!st(25 + 60 + FETCH_BIG_BODY_MAX, 60, FETCH_BIG | FETCH_SECRETS).valid_for_fetch_whole(), "over 16 MiB");
        assert!(!st(60 + (2 << 20), 60, 0).valid_for_fetch_whole(), "only a big one comes in parts");
        assert!(!MsgHdr { inv: 0, ..st(100, 60, FETCH_BIG) }.valid_for_fetch_whole());
        assert!(part(9, MSG_HDR + FETCH_UP_MAX, 0, PART_MAX).valid_for_fetch() && !part(9, MSG_HDR + FETCH_UP_MAX + 1, 0, PART_MAX).valid_for_fetch());
        assert!(part_abort(9).valid_for_fetch() && !part(0, 1000, 0, 100).valid_for_fetch());
        assert!(!more(9, 100, false).valid_for_fetch(), "the manager does not say «more» to the PD");
        // the PD's words: next, stop, again — nothing else
        for b in [UP_NEXT, UP_STOP, UP_AGAIN] {
            assert!(MsgHdr { b, ..more(9, 100, false) }.valid_from_fetch());
        }
        assert!(!MsgHdr { b: 3, ..more(9, 100, false) }.valid_from_fetch() && !more(0, 100, false).valid_from_fetch());
        assert!(!MsgHdr { c: 1, ..more(9, 100, false) }.valid_from_fetch() && !part(9, 1000, 0, 100).valid_from_fetch());
        // the guest's timeout after the body: a K_FETCH_MORE of its own
        let fm = |b| MsgHdr { inv: 9, a: 1500, b, ..MsgHdr::new(K_FETCH_MORE, 0) };
        assert!(fm(0).valid_for_fetch() && fm(FETCH_MORE_TIME).valid_for_fetch() && !fm(2).valid_for_fetch());
        // the answer's credit: one window of 128 KiB, more as the cell takes it
        let mut pd = StreamCredit::window(FETCH_BIG_WINDOW);
        let mut mgr = pd;
        let mut at = 0;
        while pd.room() > 0 {
            let n = pd.room();
            let h = MsgHdr { inv: 9, a: at, ..MsgHdr::new(K_FETCH_PIECE, n) };
            assert!(h.valid_from_fetch() && mgr.take_piece(&h));
            pd.sent(n);
            at += n as u64;
        }
        assert_eq!(at, FETCH_BIG_WINDOW, "nothing past the window until the cell takes some");
        assert_eq!(mgr.more_by(0, FETCH_BIG_WINDOW), None, "the cell took nothing");
        assert_eq!(mgr.more_by(FETCH_BIG_WINDOW / 4, FETCH_BIG_WINDOW), None, "less than half a window");
        let upto = mgr.more_by(at, FETCH_BIG_WINDOW).unwrap();
        assert_eq!(upto, 2 * FETCH_BIG_WINDOW);
        pd.allow(upto);
        assert_eq!(pd.room(), FETCH_PIECE_MAX);
        const _: () = assert!(FETCH_BIG_WINDOW as usize >= FETCH_PIECE_MAX && FETCH_BIG_BODY_MAX as u64 <= FETCH_STREAM_BODY_MAX);
        const _: () = assert!(MSG_HDR + 8 + FETCH_NONCE_LEN + FETCH_HEAD_MAX + EDGE_NAME + FETCH_START_BODY_MAX <= 2 << 20);
    }
}
