// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Ops run outside the guardian PD (DATA_LINK §5.2 (6)): a custom op's code runs in a cell of
//! the manager's (`fnd-oprun`, one cell per op, no host calls — the same module host N runs with
//! `FND_RUNNER=cell:`), and the PD cannot wait for it: one thread, one event loop. So the request
//! is **parked** and the op is **deferred**:
//!
//! 1. The guardian handles the request as always; when it reaches the op's code, [`DeferredOps`]
//!    (its `OpRunner`) has no answer yet — it notes the job (`lang`, code, the input with the rows
//!    read) and fails the request with `Unavailable`. Nothing was written (the op is the last step
//!    before the commit); the per-space lock is released.
//! 2. The loop sees the job, keeps the request (head and body) and hands the job out
//!    ([`super::DataLoop::take_op_jobs`]) — the PD puts it on the manager's rings.
//! 3. The manager's answer comes back ([`super::DataLoop::op_result`]): the loop gives it to
//!    [`DeferredOps`] and runs the **same request again** from the start. The guardian re-reads the
//!    rows, re-checks the policy and asks the runner — which answers from the result **if the input
//!    is the same** (the rows did not change while the cell ran: an op is a pure function of its
//!    input, so the result still holds). Changed rows: the result is dropped and a new job is asked,
//!    up to [`super::OP_ROUNDS_MAX`] rounds, then `409 conflict`. No answer within
//!    [`super::OP_TIMEOUT_MS`]: `503 unavailable`; the session gone: the request with it.
//!
//! Idempotency, `if: {pos}`, the policy and the invariants are untouched: every round is a full
//! request; the only new state is one job and one result per parked request.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde_json::Value;
use uno_guardian_core::sync::Mutex;
use uno_guardian_core::{OpRunner, RunError};

/// One op to run in a cell: what [`OpRunner::run`] was asked.
#[derive(Debug, Clone, PartialEq)]
pub struct OpJob {
    pub lang: String,
    /// Spark's `sha256:<hex>` of `<lang>\n<code>`.
    pub code_hash: String,
    pub code: String,
    /// `{args, rows, me}` — the rows as read for this round.
    pub input: Value,
}

#[derive(Default)]
struct State {
    /// No rings to the manager in this image: every custom op is refused with a plain reason.
    offline: bool,
    /// The job the last `run` asked for and nobody has taken yet.
    asked: Option<OpJob>,
    /// A result for the next `run` of this exact job.
    ready: Option<(OpJob, Result<Value, RunError>)>,
}

/// The node's op runner: answers from a result given for the same job, otherwise asks for one.
pub struct DeferredOps {
    st: Mutex<State>,
}

impl Default for DeferredOps {
    fn default() -> Self {
        DeferredOps::new()
    }
}

impl DeferredOps {
    pub fn new() -> Self {
        DeferredOps { st: Mutex::new(State::default()) }
    }

    /// The job the last request asked for, once.
    pub fn take_asked(&self) -> Option<OpJob> {
        self.st.lock().asked.take()
    }

    /// A result for `job`, used by the next `run` that asks for exactly that job.
    pub fn give(&self, job: OpJob, out: Result<Value, RunError>) {
        self.st.lock().ready = Some((job, out));
    }

    /// Forget a result nobody asked for (the request ended before the runner), and any job.
    pub fn clear(&self) {
        let mut g = self.st.lock();
        g.asked = None;
        g.ready = None;
    }

    pub fn has_ready(&self) -> bool {
        self.st.lock().ready.is_some()
    }

    /// The node has no way to run an op (no rings to the manager): `run` refuses with the reason
    /// instead of asking for a job nobody would take.
    pub fn set_offline(&self) {
        self.st.lock().offline = true;
    }
}

impl OpRunner for DeferredOps {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError> {
        let mut g = self.st.lock();
        if g.offline {
            return Err(RunError::Unavailable("custom ops run in a cell of the manager's; this image has no rings to it (gen_system.py guardian=1)".into()));
        }
        if g.ready.as_ref().is_some_and(|(j, _)| j.code_hash == code_hash && j.lang == lang && &j.input == input) {
            return g.ready.take().map(|(_, out)| out).unwrap_or_else(|| Err(RunError::Unavailable("no result".into())));
        }
        // A result for other rows (they changed while the cell ran) is not an answer to this.
        g.ready = None;
        g.asked = Some(OpJob { lang: lang.to_string(), code_hash: code_hash.to_string(), code: code.to_string(), input: input.clone() });
        Err(RunError::Unavailable("the op runs in a cell; the request waits for its answer".into()))
    }
}

/// A parked request: its op is in a cell.
pub(crate) struct Parked {
    pub(crate) job_id: u64,
    pub(crate) id: u64,
    pub(crate) head: Vec<u8>,
    pub(crate) body: Vec<u8>,
    pub(crate) job: OpJob,
    pub(crate) rounds: u8,
    pub(crate) deadline: u64,
}
