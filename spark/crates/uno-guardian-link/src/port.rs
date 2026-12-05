// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The guardian's rings to the manager (DATA_LINK §5.2 (6)): where the jobs of [`crate::ops`]
//! go and the cells' answers come from.
//!
//! Two `spark-bmsg` rings like the broker's (`gm_in`: guardian → manager, `gm_out`: manager →
//! guardian; gen_system.py `guardian=1`), one Microkit channel. Out: `K_OP_RUN` (`inv` = the job
//! id, `a` = [`OPRUN_DEPLOY`] — the `fnd-oprun` module the gateway deploys at the start of every
//! session, `b` / `c` = the CPU / wall budget in µs; payload = the `CellIn::Invoke` for the cell,
//! exactly as the broker's `K_INVOKE` carries it — the manager does not look inside; head and body
//! as host N's `cell.rs` sends them: `POST https://fnd-oprun.cell/op`, `{lang, code_hash, code,
//! input, instructions, wall_ms}`). In: `K_FRAME` (the cell's `Response` / `Error` / `Done`, `inv` = the job id;
//! the answer is read as host N reads it) and `K_SPACE_CALL` (a cell's call to a space: `inv` =
//! the invocation, `a` = the call id, payload = the encoded `Frame::GuardianReq` the manager built
//! with the vouching headers), answered with `K_SPACE_RESULT` (the encoded `CellIn::Result`: the
//! guardian's answer read as the gateway reads it — `2xx` → the body, a `4xx` with an error object →
//! the object with its `status`, anything else → `Unavailable`). An op's cell has no host calls
//! (the manager answers them itself); a space call comes from an app's cell over the local route
//! ((6b): [`DataLoop::local_call`] — without the headers the guardian refuses, fail closed; a custom op
//! parks for its cell and a write waits for the copy as for the gateway, the answer goes out when ready).
//!
//! The port holds no request: a result goes to [`DataLoop::op_result`], which re-runs the parked
//! request; a result for a job the loop no longer waits for (timed out, session gone) is dropped.
//!
//! **Messages larger than one ring message** (multi-part transfers: a `KvPut` of 1 MiB,
//! the answer to a `KvGet` of one) cross in parts, `K_PART`: the manager sends the parts of one
//! message in a row, the port gathers them — one message at a time, at most `GUARDIAN_CALL_MAX`
//! with its header (a cell's `env.KV.batch` with a 1 MiB value in base64), a larger one refused on
//! its first part — and then takes the message through the
//! same gate and the same code as one that came whole. An answer over `CELL_MSG_MAX` goes back the
//! same way, its parts queued in the outbox like any message. A message that fits stays one message.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use serde_json::{Value, json};
use spark_bmsg::{CALL_MSG_MAX, CELL_MSG_MAX, GUARDIAN_CALL_MAX, K_FRAME, K_OP_RUN, K_PART, K_SPACE_CALL, K_SPACE_RESULT, MSG_HDR, MsgHdr, OPRUN_DEPLOY, PART_MAX, Reader, RingError, Writer};
use spark_proto::cont::{Assembly, Push};
use spark_proto::cell::CellIn;
use spark_proto::{ErrCode, Frame, HostReply, HostResult, InvokeLimits, Outcome};
use uno_guardian_core::policy::Policy;
use uno_guardian_core::{Clock, OpRunner, RunError, Store, Upstream};

use crate::repl::Checkpoints;
use crate::{DataLoop, DeferredOps, OpJob};

/// What an op's cell may spend: generous against host N's (`cpu_us` 100 ms, `wall_us` 500 ms) —
/// the node's cells run under TCG on the stand, and an op that runs long only holds its own
/// request ([`crate::OP_TIMEOUT_MS`] bounds the wait anyway). The first op of a cold cell pays the
/// JS runtime's start inside this budget: measured on the stand (QEMU TCG, 30.10) it is more than
/// 200 ms of CPU — 1 s leaves room for it there and still bounds a runaway op to one second of one
/// core per request; a warm op took 75 ms round trip (emulator).
pub const OP_LIMITS: InvokeLimits = InvokeLimits { cpu_us: 1_000_000, wall_us: 3_000_000, mem_bytes: 64 << 20 };

/// More than this waiting for the manager: the oldest jobs are dropped (their requests time out).
const OUTBOX_MAX: usize = 4 << 20;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PortStats {
    /// Jobs put on the ring.
    pub jobs_out: u64,
    /// `Done` frames read.
    pub results: u64,
    /// Results no request waited for any more.
    pub late: u64,
    /// Jobs too big for a message (answered `422 op_failed` at once).
    pub too_big: u64,
    /// Messages the gate refused, and frames that could not be decoded.
    pub bad_msgs: u64,
    /// `K_SPACE_CALL`s answered.
    pub space_calls: u64,
    /// Of them, answered `Unavailable` (not a `2xx`, not a `4xx` with an error object).
    pub space_unavailable: u64,
    /// Messages of the manager's gathered from parts, and answers sent in parts.
    pub parts_in: u64,
    pub parts_out: u64,
    /// Messages in parts that never became whole: given up by the manager, out of order, over
    /// the bound, or not a message once gathered.
    pub parts_dropped: u64,
}

/// The frames of one invocation before its `Done`.
struct Partial {
    job: u64,
    response: Option<(Vec<u8>, Vec<u8>)>,
    error: Option<String>,
}

/// The guardian's side of the rings to the manager.
pub struct OpPort {
    rx: Reader,
    tx: Writer,
    ops: Arc<DeferredOps>,
    partial: Vec<Partial>,
    outbox: VecDeque<(MsgHdr, Vec<u8>)>,
    outbox_bytes: usize,
    pub limits: InvokeLimits,
    /// The cell's instruction budget for the op (`FND_OP_INSTRUCTIONS` on host N); `None`: the module's own.
    pub instructions: Option<u64>,
    random: fn() -> [u8; 32],
    seq: u64,
    /// The local route's calls in the loop: `(its id, the invocation, the call id)`.
    calls: Vec<(u64, u64, u64)>,
    /// The manager's message that is coming in parts, and its transfer number.
    gather: Assembly,
    gather_xfer: u64,
    /// The number of the last answer sent in parts.
    xfer: u64,
    /// An answer larger than this goes in parts of at most `part_max` bytes: one ring message
    /// (`CELL_MSG_MAX`) and `PART_MAX`; smaller in tests.
    pub msg_max: usize,
    pub part_max: usize,
    /// A ring position that cannot be: nothing more goes either way.
    pub broken: bool,
    pub stats: PortStats,
}

impl OpPort {
    /// `from_manager` / `to_manager`: the two ring regions (`RING_HDR` + `cap` bytes each); `ops`:
    /// the runner the loop's guardian was built with ([`DataLoop::attach_ops`] gets the same one).
    ///
    /// # Safety
    /// As for [`Reader::new`] / [`Writer::new`]: both regions mapped read-write for the life of
    /// the port, 8-byte aligned, `cap` a power of two; only the manager writes `from_manager`.
    pub unsafe fn new(from_manager: *mut u8, to_manager: *mut u8, cap: usize, ops: Arc<DeferredOps>, random: fn() -> [u8; 32]) -> Self {
        let (rx, tx) = unsafe { (Reader::new(from_manager, cap), Writer::new(to_manager, cap)) };
        OpPort { rx, tx, ops, partial: Vec::new(), outbox: VecDeque::new(), outbox_bytes: 0, limits: OP_LIMITS, instructions: None, random, seq: 0, calls: Vec::new(), gather: Assembly::new(MSG_HDR + GUARDIAN_CALL_MAX), gather_xfer: 0, xfer: 0, msg_max: CELL_MSG_MAX, part_max: PART_MAX, broken: false, stats: PortStats::default() }
    }

    /// Reads what the manager wrote (results to the loop, space calls answered), puts the loop's
    /// new jobs on the ring. Returns who to notify: `(the manager, the broker)` — the broker when
    /// a result let the loop answer a request.
    pub fn pump<S: Store + Checkpoints, R: OpRunner, U: Upstream, C: Clock, P: Policy>(&mut self, l: &mut DataLoop<S, R, U, C, P>) -> (bool, bool) {
        if self.broken {
            return (false, false);
        }
        let mut broker = false;
        let mut buf = vec![0u8; 0];
        loop {
            let h = match self.rx.peek() {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(_) => {
                    self.broken = true;
                    return (false, broker);
                }
            };
            if !h.valid_from_manager() {
                self.stats.bad_msgs += 1;
                self.rx.consume(&h);
                continue;
            }
            buf.resize(h.len as usize, 0);
            if !self.rx.payload(&h, 0, &mut buf) {
                self.broken = true;
                return (false, broker);
            }
            if h.kind == K_PART {
                // The message is taken once its last part is in; the ring's room is given back first.
                let whole = self.part(&h, &buf);
                self.rx.consume(&h);
                if let Some(stream) = whole {
                    match spark_bmsg::whole(&stream) {
                        Some((inner, payload)) if inner.valid_from_manager_whole() => {
                            self.stats.parts_in += 1;
                            broker |= self.message(l, &inner, payload);
                        }
                        _ => self.stats.parts_dropped += 1,
                    }
                }
                continue;
            }
            if self.gather.open() {
                // The manager sends the parts of a message in a row: another message in between
                // means it gave that one up.
                self.gather.clear();
                self.stats.parts_dropped += 1;
            }
            broker |= self.message(l, &h, &buf);
            self.rx.consume(&h);
        }
        // A result may ask again (the rows changed): those jobs go out in the same pass.
        for (job_id, job) in l.take_op_jobs() {
            broker |= self.send_job(l, job_id, &job);
        }
        // The local route's answers that waited for an op's cell or the keeper (the loop's `poll`).
        self.send_local(l);
        (self.flush(), broker)
    }

    /// One part from the manager: the whole message's bytes (its header, its payload) once the
    /// last one is in.
    fn part(&mut self, h: &MsgHdr, data: &[u8]) -> Option<Vec<u8>> {
        if h.part_aborts() {
            if self.gather.open() && h.inv == self.gather_xfer {
                self.gather.clear();
                self.stats.parts_dropped += 1;
            }
            return None;
        }
        let was_open = self.gather.open();
        if h.a != 0 && h.inv != self.gather_xfer {
            // not the open message's: nobody's (its start was refused, or never came)
            self.stats.bad_msgs += 1;
            return None;
        }
        match self.gather.push(h.b as usize, h.a as usize, data) {
            Push::Whole(v) => Some(v),
            Push::More => {
                if h.a == 0 {
                    // a new message replaced a half-gathered one
                    self.stats.parts_dropped += was_open as u64;
                    self.gather_xfer = h.inv;
                }
                None
            }
            Push::Dropped | Push::Refused(_) => {
                self.stats.parts_dropped += 1;
                None
            }
        }
    }

    /// One message of the manager's, whole (as it came, or gathered from its parts): `true` if the
    /// loop queued an answer for the broker.
    fn message<S: Store + Checkpoints, R: OpRunner, U: Upstream, C: Clock, P: Policy>(&mut self, l: &mut DataLoop<S, R, U, C, P>, h: &MsgHdr, buf: &[u8]) -> bool {
        match h.kind {
            K_FRAME => match spark_proto::decode(buf) {
                Ok((id, f, _)) => return self.frame(l, id, f),
                Err(_) => self.stats.bad_msgs += 1,
            },
            K_SPACE_CALL => {
                self.stats.space_calls += 1;
                match spark_proto::decode(buf) {
                    Ok((_, Frame::GuardianReq { head, body }, _)) => {
                        let id = l.local_call(&head, body);
                        self.calls.push((id, h.inv, h.a));
                        // What is answered at once goes out in the order the calls came.
                        self.send_local(l);
                    }
                    _ => {
                        self.stats.bad_msgs += 1;
                        self.send_space_result(h.inv, h.a, Err(ErrCode::BadArg));
                    }
                }
            }
            _ => self.stats.bad_msgs += 1,
        }
        false
    }

    /// The loop's answers to local calls, as `K_SPACE_RESULT`s.
    fn send_local<S: Store + Checkpoints, R: OpRunner, U: Upstream, C: Clock, P: Policy>(&mut self, l: &mut DataLoop<S, R, U, C, P>) {
        for (id, f) in l.take_local() {
            let Some(i) = self.calls.iter().position(|c| c.0 == id) else { continue };
            let (_, inv, call) = self.calls.remove(i);
            // A `Kv*` host call's answer is the result itself (`kv::KV_CALL_PATH`); a copy refusal
            // or a too-large answer on its way is a plain error frame, read as for `space.*`.
            let r = match &f {
                Frame::GuardianResp { head, body } => crate::kv::host_result(&resp_headers(head), body).unwrap_or_else(|| space_result(&f)),
                _ => space_result(&f),
            };
            if r.is_err() {
                self.stats.space_unavailable += 1;
            }
            self.send_space_result(inv, call, r);
        }
    }

    /// `K_SPACE_RESULT` for call `call` of invocation `inv`.
    fn send_space_result(&mut self, inv: u64, call: u64, result: HostResult) {
        let mut r = MsgHdr::new(K_SPACE_RESULT, 0);
        r.inv = inv;
        r.a = call;
        let mut body = spark_proto::head_to_bytes(&CellIn::Result { result });
        // The manager takes at most this much for one call, in parts; more would break the ring,
        // not one call.
        if body.len() > CALL_MSG_MAX {
            body = spark_proto::head_to_bytes(&CellIn::Result { result: Err(ErrCode::TooLarge) });
        }
        if body.len() <= self.msg_max.min(CELL_MSG_MAX) {
            return self.queue(r, body);
        }
        // More than one ring message: the message's own header and its payload, cut into parts.
        r.len = body.len() as u32;
        let mut stream = Vec::with_capacity(MSG_HDR + body.len());
        stream.extend_from_slice(&r.to_bytes());
        stream.extend_from_slice(&body);
        drop(body);
        self.xfer += 1;
        self.stats.parts_out += 1;
        for (off, n) in spark_proto::cont::pieces(stream.len(), self.part_max.clamp(1, PART_MAX)) {
            self.queue(spark_bmsg::part(self.xfer, stream.len(), off, n), stream[off..off + n].to_vec());
        }
    }

    /// One frame of the manager's; `true`: the loop queued an answer for the broker.
    fn frame<S: Store + Checkpoints, R: OpRunner, U: Upstream, C: Clock, P: Policy>(&mut self, l: &mut DataLoop<S, R, U, C, P>, id: u64, f: Frame) -> bool {
        match f {
            Frame::Response { head, body } => self.partial_of(id).response = Some((head, body)),
            Frame::Error { text } => self.partial_of(id).error = Some(String::from_utf8_lossy(&text).into_owned()),
            Frame::Done { outcome, .. } => {
                self.stats.results += 1;
                let p = match self.partial.iter().position(|p| p.job == id) {
                    Some(i) => self.partial.swap_remove(i),
                    None => Partial { job: id, response: None, error: None },
                };
                if !l.waits_for(id) {
                    self.stats.late += 1;
                    return false;
                }
                return l.op_result(id, result(outcome, p.response, p.error, &self.limits));
            }
            // Log, CellInfo, Trace: a cell's own matters
            _ => {}
        }
        false
    }

    fn partial_of(&mut self, id: u64) -> &mut Partial {
        if let Some(i) = self.partial.iter().position(|p| p.job == id) {
            return &mut self.partial[i];
        }
        self.partial.push(Partial { job: id, response: None, error: None });
        self.partial.last_mut().expect("just pushed")
    }

    /// `true`: the job could not go and the loop answered the request instead (notify the broker).
    fn send_job<S: Store + Checkpoints, R: OpRunner, U: Upstream, C: Clock, P: Policy>(&mut self, l: &mut DataLoop<S, R, U, C, P>, job_id: u64, job: &OpJob) -> bool {
        self.seq += 1;
        // `wall_ms`: the cell's own wall budget (fnd-oprun's default is host N's 50 ms, too short for a cold
        // cell's first run on the node); the manager's `limits` bound the cell either way.
        let body = json!({"lang": job.lang, "code_hash": job.code_hash, "code": job.code, "input": job.input, "instructions": self.instructions, "wall_ms": self.limits.wall_us / 1000}).to_string().into_bytes();
        let head = br#"{"method":"POST","url":"https://fnd-oprun.cell/op","headers":[["content-type","application/json"]]}"#.to_vec();
        let clock = &l.service.guardian.clock;
        let realtime_ns = if clock.wall_known() { clock.now_ms() * 1_000_000 } else { 0 };
        let msg = CellIn::Invoke { limits: self.limits.clone(), seed: (self.random)(), realtime_ns, env: Vec::new(), head, body };
        let bytes = spark_proto::head_to_bytes(&msg);
        if bytes.len() > CELL_MSG_MAX {
            self.stats.too_big += 1;
            let why = format!("the op with its rows is {} bytes; a cell takes {} at most", bytes.len(), CELL_MSG_MAX);
            // Re-runs the request: the runner answers with this, `422 op_failed`.
            return l.op_result(job_id, Err(RunError::Failed(why)));
        }
        let mut h = MsgHdr::new(K_OP_RUN, bytes.len());
        h.inv = job_id;
        h.a = OPRUN_DEPLOY;
        h.b = self.limits.cpu_us;
        h.c = self.limits.wall_us;
        self.queue(h, bytes);
        self.stats.jobs_out += 1;
        false
    }

    fn queue(&mut self, h: MsgHdr, p: Vec<u8>) {
        self.outbox_bytes += spark_bmsg::MSG_HDR + p.len();
        self.outbox.push_back((h, p));
        while self.outbox_bytes > OUTBOX_MAX {
            if let Some((_, p)) = self.outbox.pop_front() {
                self.outbox_bytes -= spark_bmsg::MSG_HDR + p.len();
            }
        }
    }

    fn flush(&mut self) -> bool {
        let mut wrote = false;
        while let Some((h, p)) = self.outbox.front() {
            match self.tx.put(h, &[p]) {
                Ok(true) => {
                    self.outbox_bytes -= spark_bmsg::MSG_HDR + p.len();
                    self.outbox.pop_front();
                    wrote = true;
                }
                Ok(false) => break,
                Err(RingError::TooBig) => {
                    self.outbox_bytes -= spark_bmsg::MSG_HDR + p.len();
                    self.outbox.pop_front();
                }
                Err(RingError::PeerBroken) => {
                    self.broken = true;
                    break;
                }
            }
        }
        wrote
    }

    /// Jobs queued but not on the ring yet (the manager's ring is full).
    pub fn waiting(&self) -> usize {
        self.outbox.len()
    }

    /// The runner the port serves (the same one the loop's guardian runs ops with).
    pub fn ops(&self) -> &Arc<DeferredOps> {
        &self.ops
    }
}

/// The guardian's answer to a `space.*` call as the gateway hands it to a cell (`guardian_answer`
/// in spark-gw): a `2xx` body as is; a `4xx` (not `401`) whose body is an error object gets its
/// `status` and goes to the cell as the answer; anything else is `Unavailable`.
/// The headers of a `GuardianResp` head (none if it does not read).
fn resp_headers(head: &[u8]) -> Vec<(String, String)> {
    let h: Value = serde_json::from_slice(head).unwrap_or(Value::Null);
    h["headers"].as_array().map(|a| a.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string()))).collect()).unwrap_or_default()
}

pub fn space_result(f: &Frame) -> HostResult {
    let Frame::GuardianResp { head, body } = f else { return Err(ErrCode::Internal) };
    let status = serde_json::from_slice::<Value>(head).ok().and_then(|h| h["status"].as_u64()).unwrap_or(0);
    if (200..300).contains(&status) {
        return Ok(HostReply::Bytes(body.clone()));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(mut o)) if (400..500).contains(&status) && status != 401 && o.get("error").is_some_and(Value::is_string) => {
            o.insert("status".into(), Value::from(status));
            Ok(HostReply::Bytes(Value::Object(o).to_string().into_bytes()))
        }
        _ => Err(ErrCode::Unavailable),
    }
}

/// A cell's end read as host N's `cell.rs` reads it: `200` with a JSON body is the op's answer;
/// anything else is the op's failure (`422 op_failed`), except a cell that was never run.
pub fn result(outcome: Outcome, response: Option<(Vec<u8>, Vec<u8>)>, error: Option<String>, limits: &InvokeLimits) -> Result<Value, RunError> {
    match outcome {
        Outcome::Ok => {
            let Some((head, body)) = response else {
                return Err(RunError::Failed("the op cell answered nothing".into()));
            };
            // the app's code wrote both: bounded before a `Value` of them is built
            if !uno_guardian_core::api::json_fits(&head) || !uno_guardian_core::api::json_fits(&body) {
                return Err(RunError::Failed(format!("op cell answer: too heavy to read (about {} MiB of the guardian's memory at most)", uno_guardian_core::api::JSON_COST_MAX >> 20)));
            }
            let status = serde_json::from_slice::<Value>(&head).ok().and_then(|h| h["status"].as_u64()).unwrap_or(0);
            let v: Value = serde_json::from_slice(&body).map_err(|e| RunError::Failed(format!("op cell answer: {e}")))?;
            if status == 200 {
                Ok(v)
            } else {
                Err(RunError::Failed(format!("op cell {status}: {}", v["message"].as_str().unwrap_or(&v.to_string()))))
            }
        }
        Outcome::CpuLimit => Err(RunError::Failed(format!("op cell: the CPU budget of {} ms is spent", limits.cpu_us / 1000))),
        Outcome::WallLimit => Err(RunError::Failed(format!("op cell: the wall budget of {} ms is spent", limits.wall_us / 1000))),
        Outcome::Oom => Err(RunError::Failed(format!("op cell: the memory ceiling of {} MiB is hit", limits.mem_bytes >> 20))),
        Outcome::Trap => Err(RunError::Failed(format!("op cell trapped: {}", error.unwrap_or_default()))),
        Outcome::NoResponse => Err(RunError::Failed("op cell: no answer".into())),
        Outcome::Cancelled | Outcome::Unavailable => Err(RunError::Unavailable(match error {
            Some(e) => format!("op cell: not run: {e}"),
            None => "op cell: not run".into(),
        })),
    }
}
