// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The data link's messages larger than one ring message, in parts (multi-part
//! transfer): a KV value of the plan's 1 MiB written or read on the gateway's path
//! (`/internal/kv` over the data link) as on the edge's.
//!
//! One mechanism, the one of the cell's rings: a message that fits one message of the broker ↔
//! guardian ring (`DATA_MSG_MAX`) stays one, byte for byte; a larger one travels as
//! `Frame::GuardianPart`s — the head whole on the first part, the body in pieces of
//! `DATA_PART_MAX`, each with the body's `total` and its own `offset` — and is gathered with
//! [`spark_proto::cont::Assembly`] under a bound set from the first part before a byte is kept.
//!
//! - **The request (gateway → node)**: [`Gather`], one `Assembly` per request id, at most
//!   [`OPEN_MAX`] at once. The bound is the plan's `value_max` (`x-uno-kv-value-max`, at most
//!   the node's `kv::VALUE_MAX`) + [`PARTS_SLACK`] for `/internal/kv`; for a batch
//!   (`POST /internal/kv/{ns}`, JSON with `value_b64`) the base64 of it + [`PARTS_SLACK`]: one
//!   value of the plan's size with small operations around it (two 1 MiB values are `413`, as
//!   the journal's slot could not take their batch anyway); one message for anything else
//!   (nothing else needs parts). Over the bound: `413` on the first part, nothing kept. A
//!   gap, a repeat, a changed `total`: `400`, what was gathered is freed, the rest of that
//!   request's parts are nobody's. Offset 0 starts the request again; `total` 0 gives it up.
//! - **The answer (node → gateway)**: only when the request says the gateway takes parts
//!   (`x-uno-parts: N`, `spark_proto::PARTS_HEADER`) and the body is at most `N` (and
//!   [`ANSWER_MAX`]); [`link_frames`] cuts it. Without the header (an old gateway) the answer
//!   stays one message, and a larger one is `503` "ask for less", as before.
//!
//! Compatibility both ways: the node says `caps=parts` in its `Hello`; a gateway sends parts and
//! the header only to a node that says it. An old node never sees a part; an old gateway never
//! gets one.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec::Vec;

use spark_proto::cont::{Assembly, Push, Refusal, pieces};
use spark_proto::{DATA_FRAME_MAX, DATA_PART_MAX, Frame, PARTS_HEADER};
use uno_guardian_core::Request;

use crate::{error_frame, head_fits, kv, request_from_head};

/// What wraps a KV value beyond the plan's `value_max` in one request or answer.
pub const PARTS_SLACK: usize = 64 << 10;
/// The base64 of `n` bytes (with padding).
pub const fn b64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}
/// A batch request gathered at most: the base64 of the node's largest value + [`PARTS_SLACK`]
/// (1 463 640 bytes; spark-gw `data_link::PARTS_REQ_MAX` is the same).
pub const BATCH_REQ_MAX: usize = b64_len(kv::VALUE_MAX) + PARTS_SLACK;
/// Requests gathered at once (the gateway's big writes in flight): `OPEN_MAX` ×
/// [`BATCH_REQ_MAX`] (under 6 MiB) of the guardian's 256 MiB heap at most. One more is `503`,
/// retry.
pub const OPEN_MAX: usize = 4;
/// An answer body sent in parts at most, whatever the gateway would take.
pub const ANSWER_MAX: usize = kv::VALUE_MAX + PARTS_SLACK;

/// The largest body the guardian gathers for this request: the plan's KV value with room around
/// it for `/internal/kv` (its base64 for a batch), one message otherwise.
pub fn request_bound(req: &Request) -> usize {
    if req.path == uno_guardian_core::kv::KV_PATH || req.path.starts_with("/internal/kv/") {
        let value_max = kv::limits(req).value_max.min(kv::VALUE_MAX);
        // `POST /internal/kv/{ns}`: a batch, its values in base64 (`kv_http`).
        let batch = req.method == "POST" && req.path.strip_prefix("/internal/kv/").is_some_and(|ns| !ns.is_empty() && !ns.contains('/'));
        if batch { b64_len(value_max) + PARTS_SLACK } else { value_max + PARTS_SLACK }
    } else {
        DATA_FRAME_MAX
    }
}

/// How much of an answer's body the gateway takes in parts (`x-uno-parts`); `None`: one message.
pub fn answer_room(req: &Request) -> Option<usize> {
    req.header(PARTS_HEADER).and_then(|v| v.trim().parse::<u64>().ok()).map(|n| usize::try_from(n).unwrap_or(usize::MAX).min(ANSWER_MAX))
}

/// What became of one part.
#[derive(Debug)]
pub enum Gathered {
    /// Kept; the request is not whole yet.
    More,
    /// The last part: the request, as if it had come as one `GuardianReq`.
    Whole { head: Vec<u8>, body: Vec<u8> },
    /// The request is over: this answer goes back with its id.
    Refused(Frame),
    /// Nothing to say: the gateway gave the request up, or a part of a request that is not open.
    Quiet,
}

/// The requests being gathered on the data link, by wire id.
#[derive(Default)]
pub struct Gather {
    open: BTreeMap<u64, (Vec<u8>, Assembly)>,
}

impl Gather {
    pub const fn new() -> Gather {
        Gather { open: BTreeMap::new() }
    }

    /// Requests half-gathered.
    pub fn open(&self) -> usize {
        self.open.len()
    }

    /// Bytes held for them (what was reserved: each request's `total`).
    pub fn held(&self) -> usize {
        self.open.values().map(|(h, a)| h.len() + a.total()).sum()
    }

    /// The session ended: everything half-gathered is freed.
    pub fn clear(&mut self) {
        self.open.clear();
    }

    /// One `GuardianPart` of request `id`.
    pub fn part(&mut self, id: u64, head: Vec<u8>, total: u64, offset: u64, data: &[u8]) -> Gathered {
        let total = usize::try_from(total).unwrap_or(usize::MAX);
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        if offset == 0 {
            // A new request under this id: whatever was half-gathered of it is dropped.
            self.open.remove(&id);
            if total == 0 {
                return Gathered::Quiet;
            }
            if !head_fits(&head) {
                return Gathered::Refused(error_frame(413, "too_large", "the request head is too heavy to read (a few headers are expected)"));
            }
            let Some(req) = request_from_head(&head, Vec::new()) else {
                return Gathered::Refused(error_frame(400, "bad_request", "the request head is not JSON {method, path, query, headers}"));
            };
            let limit = request_bound(&req);
            if total > limit {
                return Gathered::Refused(refusal(Refusal::TooLarge, limit));
            }
            if self.open.len() >= OPEN_MAX {
                return Gathered::Refused(error_frame(503, "unavailable", &format!("{OPEN_MAX} large requests are being received already; retry")));
            }
            let mut a = Assembly::new(limit);
            return match a.push(total, 0, data) {
                Push::More => {
                    self.open.insert(id, (head, a));
                    Gathered::More
                }
                Push::Whole(body) => Gathered::Whole { head, body },
                Push::Dropped => Gathered::Quiet,
                Push::Refused(r) => Gathered::Refused(refusal(r, limit)),
            };
        }
        let Some((_, a)) = self.open.get_mut(&id) else { return Gathered::Quiet };
        let limit = a.limit();
        match a.push(total, offset, data) {
            Push::More => Gathered::More,
            Push::Whole(body) => {
                let (head, _) = self.open.remove(&id).expect("the request is open");
                Gathered::Whole { head, body }
            }
            Push::Dropped => {
                self.open.remove(&id);
                Gathered::Quiet
            }
            Push::Refused(r) => {
                self.open.remove(&id);
                Gathered::Refused(refusal(r, limit))
            }
        }
    }
}

fn refusal(r: Refusal, limit: usize) -> Frame {
    match r {
        Refusal::TooLarge => error_frame(413, "too_large", &format!("the request's body is over {limit} bytes (the plan's KV value with room around it)")),
        Refusal::OutOfOrder => error_frame(400, "bad_request", "a part of the request out of order (a gap, a repeat or a changed total); nothing was kept"),
        Refusal::Malformed => error_frame(400, "bad_request", "an empty part, or one past the request's total; nothing was kept"),
        Refusal::NoMemory => error_frame(503, "unavailable", "no memory for the request now; retry"),
    }
}

/// The frames that carry `frame` with id `id` on the data link, in order: itself if its encoding
/// fits one message; a `GuardianResp` that does not, in `GuardianPart`s of [`DATA_PART_MAX`]
/// bytes of its body (the head on the first); anything else that does not fit — nothing (it
/// would break the ring).
pub fn link_frames(id: u64, frame: &Frame) -> Vec<Frame> {
    if spark_proto::encode(id, frame).len() <= DATA_FRAME_MAX {
        return alloc::vec![frame.clone()];
    }
    let Frame::GuardianResp { head, body } = frame else { return Vec::new() };
    let total = body.len() as u64;
    let parts: Vec<Frame> = pieces(body.len(), DATA_PART_MAX)
        .map(|(at, n)| Frame::GuardianPart { head: if at == 0 { head.clone() } else { Vec::new() }, total, offset: at as u64, data: body[at..at + n].to_vec() })
        .collect();
    if parts.iter().any(|p| spark_proto::encode(id, p).len() > DATA_FRAME_MAX) {
        return Vec::new();
    }
    parts
}
