// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `wasi:io` (error, poll, streams), `wasi:clocks`, `wasi:random` and `wasi:cli` for components.
//! Same sources as preview 1 ([`crate::wasi`]): stdout/stderr → the Spark's log, clocks from the
//! gateway quantized to 1 ms, ChaCha20 from the invocation seed, public variables only.

use super::wasi::{cli, clocks, http as wh, io, random};
use super::held::Held;
use super::{MAX_BODY, MAX_POLL, MAX_RANDOM, MAX_READ_CHUNK, WRITE_BUDGET, trap};
use crate::host::Invocation;
use crate::wasi::{CLOCK_MONOTONIC, CLOCK_REALTIME, CLOCK_RES_NS};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use io::streams::StreamError;
use wh::types::ErrorCode;
use spark_proto::{ErrCode, HostCall, HostReply, Outcome};
use wasmtime::component::Resource;

/// `wasi:io/error.error`: what a failed stream operation can tell (HTTP bodies only; bundle
/// reads cannot fail).
pub struct IoError {
    pub(crate) msg: String,
    pub(crate) http: Option<wh::types::ErrorCode>,
}

/// `wasi:io/poll.pollable`.
pub enum Pollable {
    /// Streams and trailers: in-memory, never block.
    Ready,
    /// Monotonic clock (ns, the guest's time base).
    Deadline(u64),
    /// `future-incoming-response` (table rep): ready once its request has run (old gateway) or
    /// its answer was collected from the gateway (`HostCall::FetchWait`, in `poll`/`block`).
    Response(u32),
}

enum Data {
    /// A body: charged to the invocation while it is here.
    Owned(Held),
    /// A bundle file, shared with every invocation of the version.
    Shared(crate::vfs::FileData),
}

impl Data {
    fn bytes(&self) -> &[u8] {
        match self {
            Data::Owned(v) => v.bytes(),
            Data::Shared(a) => a,
        }
    }
}

/// `wasi:io/streams.input-stream`: stdin (empty), a body or a bundle file, all in memory.
pub struct InputStream(In);

enum In {
    Empty,
    Bytes { data: Data, pos: usize },
}

impl InputStream {
    pub(crate) fn empty() -> InputStream {
        InputStream(In::Empty)
    }

    pub(crate) fn owned(v: Held) -> InputStream {
        InputStream(In::Bytes { data: Data::Owned(v), pos: 0 })
    }

    pub(crate) fn shared(a: crate::vfs::FileData, pos: usize) -> InputStream {
        InputStream(In::Bytes { data: Data::Shared(a), pos })
    }

    /// Up to `len` bytes (and [`MAX_READ_CHUNK`]); `None` at the end.
    fn take(&mut self, len: u64) -> Option<Vec<u8>> {
        match &mut self.0 {
            In::Empty => None,
            In::Bytes { data, pos } => {
                let d = data.bytes();
                if *pos >= d.len() {
                    return None;
                }
                let n = (d.len() - *pos).min(len.min(MAX_READ_CHUNK) as usize);
                let out = d[*pos..*pos + n].to_vec();
                *pos += n;
                Some(out)
            }
        }
    }
}

/// `wasi:io/streams.output-stream`.
pub enum OutputStream {
    /// 0 = stdout (log level info), 1 = stderr (error).
    Stdio(usize),
    /// Writes into an `outgoing-body` (table rep; the stream is its child). `closed` after a
    /// failed write, as the spec wants.
    Body { body: u32, closed: bool },
}

/// `wasi:cli/terminal-*`: never handed out (`get-terminal-*` → none).
pub struct Terminal;

impl Invocation {
    /// Precise monotonic time in the guest's time base. Never shown to the guest, not even
    /// through readiness: deadlines are compared with the quantized clock ([`Self::mono_q`]).
    pub(crate) fn mono_ns(&self) -> u64 {
        crate::wasi::MONOTONIC_ORIGIN_NS.saturating_add(self.clock.ns((self.clock.now)().saturating_sub(self.t_begin)))
    }

    /// The monotonic clock as the guest sees it (1 ms steps).
    pub(crate) fn mono_q(&self) -> u64 {
        let t = self.mono_ns();
        t - t % CLOCK_RES_NS
    }

    /// Wait without CPU until the guest's (quantized) clock reaches `deadline_ns`; past the wall
    /// budget the invocation ends.
    pub(crate) fn sleep_until(&mut self, deadline_ns: u64) -> wasmtime::Result<()> {
        let wake = deadline_ns.div_ceil(CLOCK_RES_NS).saturating_mul(CLOCK_RES_NS);
        let wait = wake.saturating_sub(self.mono_ns());
        let left = self.wall_left_ns();
        if wait > left {
            self.sleep(left);
            self.stop = Some(Outcome::WallLimit);
            return Err(trap("wall time limit reached while waiting"));
        }
        self.sleep(wait);
        Ok(())
    }

    /// Wait without CPU until one of the started requests `pending` (gateway id, future rep)
    /// finishes, or until the guest's clock reaches `deadline_ns` if that comes first; past the
    /// wall budget the invocation ends. One [`HostCall::FetchWait`]: the gateway waits.
    fn wait_fetches(&mut self, pending: &[(u32, u32)], deadline_ns: Option<u64>) -> wasmtime::Result<()> {
        let left = self.wall_left_ns();
        let until = match deadline_ns {
            Some(t) => t.div_ceil(CLOCK_RES_NS).saturating_mul(CLOCK_RES_NS).saturating_sub(self.mono_ns()).min(left),
            None => left,
        };
        if left == 0 {
            self.stop = Some(Outcome::WallLimit);
            return Err(trap("wall time limit reached while waiting for an HTTP response"));
        }
        let ids = pending.iter().map(|&(id, _)| id).collect();
        match self.call(HostCall::FetchWait { ids, timeout_ms: until.div_ceil(1_000_000) }) {
            Ok(HostReply::FetchDone { id, result }) => {
                // The gateway answers for an id it was asked about; anything else is ignored.
                if let Some(&(_, rep)) = pending.iter().find(|&&(p, _)| p == id) {
                    self.response_done(rep, result)?;
                }
                Ok(())
            }
            // The time passed with nothing done: the caller looks again.
            Ok(HostReply::Unit) => Ok(()),
            Err(ErrCode::Timeout) if self.wall_left_ns() == 0 => {
                self.stop = Some(Outcome::WallLimit);
                Err(trap("wall time limit reached while waiting for an HTTP response"))
            }
            // The gateway cannot tell (it lost the requests): every one waited for fails, so the
            // guest sees errors instead of waiting forever.
            other => {
                let e = match other {
                    Err(e) => e,
                    Ok(_) => ErrCode::Internal,
                };
                for &(_, rep) in pending {
                    self.response_done(rep, Err(e))?;
                }
                Ok(())
            }
        }
    }

    /// The gateway id of a response pollable whose request is started but not collected.
    fn pending_id(&mut self, p: &Pollable) -> wasmtime::Result<Option<(u32, u32)>> {
        Ok(match p {
            Pollable::Response(rep) => self.response_pending(*rep)?.map(|id| (id, *rep)),
            _ => None,
        })
    }

    fn pollable_ready(&mut self, p: &Pollable) -> wasmtime::Result<bool> {
        Ok(match p {
            Pollable::Ready => true,
            // Quantized: a ladder of deadlines must not become a sub-millisecond timer.
            Pollable::Deadline(t) => self.mono_q() >= *t,
            Pollable::Response(rep) => self.response_ready(*rep)?,
        })
    }

    fn io_error(&mut self, msg: impl Into<String>, http: Option<wh::types::ErrorCode>) -> wasmtime::Result<StreamError> {
        Ok(StreamError::LastOperationFailed(self.push(IoError { msg: msg.into(), http })?))
    }

    /// Append to an outgoing body through its stream; `Ok(Err(..))` is the guest-visible error.
    fn body_write(&mut self, s: &Resource<OutputStream>, bytes: &[u8]) -> wasmtime::Result<Result<(), StreamError>> {
        let (body, closed) = match self.get(s)? {
            OutputStream::Stdio(n) => {
                let n = *n;
                self.write_stdio(n, bytes);
                return Ok(Ok(()));
            }
            OutputStream::Body { body, closed } => (*body, *closed),
        };
        if closed {
            return Ok(Err(StreamError::Closed));
        }
        let body = Resource::<super::OutgoingBody>::new_borrow(body);
        let b = self.get(&body)?;
        let total = b.buf.len() + bytes.len();
        let over = match b.content_length {
            Some(n) if total as u64 > n => Some(("body larger than its content-length", b.size_error(total as u64))),
            _ if total > MAX_BODY => Some(("body larger than the 16 MiB runtime limit", b.size_error(total as u64))),
            _ => None,
        };
        let over = match over {
            None if !self.reserve(bytes.len()) => Some((
                "the plan's memory limit is reached (bodies held by the host count with the instance's memory)",
                ErrorCode::InternalError(Some("spark: memory limit of the plan".to_string())),
            )),
            other => other,
        };
        if let Some((msg, code)) = over {
            if let OutputStream::Body { closed, .. } = self.get_mut(s)? {
                *closed = true;
            }
            let e = self.io_error(msg, Some(code))?;
            return Ok(Err(e));
        }
        self.get_mut(&body)?.buf.extend(bytes);
        Ok(Ok(()))
    }

    fn out_closed(&mut self, s: &Resource<OutputStream>) -> wasmtime::Result<bool> {
        Ok(matches!(self.get(s)?, OutputStream::Body { closed: true, .. }))
    }
}

// ------------------------------------------------------------------------- wasi:io

impl io::error::Host for Invocation {}

impl io::error::HostError for Invocation {
    fn to_debug_string(&mut self, e: Resource<IoError>) -> wasmtime::Result<String> {
        Ok(self.get(&e)?.msg.clone())
    }

    fn drop(&mut self, e: Resource<IoError>) -> wasmtime::Result<()> {
        self.delete(e).map(|_| ())
    }
}

impl io::poll::Host for Invocation {
    fn poll(&mut self, list: Vec<Resource<Pollable>>) -> wasmtime::Result<Vec<u32>> {
        if list.is_empty() {
            return Err(trap("wasi:io/poll.poll called with an empty list"));
        }
        if list.len() > MAX_POLL {
            return Err(trap(alloc::format!("wasi:io/poll.poll: more than {MAX_POLL} pollables")));
        }
        loop {
            let mut ready = Vec::new();
            let mut earliest: Option<u64> = None;
            let mut pending: Vec<(u32, u32)> = Vec::new();
            for (i, p) in list.iter().enumerate() {
                let p = match self.get(p)? {
                    Pollable::Ready => Pollable::Ready,
                    Pollable::Deadline(t) => Pollable::Deadline(*t),
                    Pollable::Response(r) => Pollable::Response(*r),
                };
                if self.pollable_ready(&p)? {
                    ready.push(i as u32);
                } else if let Pollable::Deadline(t) = p {
                    earliest = Some(earliest.map_or(t, |e| e.min(t)));
                } else if let Some(idr) = self.pending_id(&p)?
                    && !pending.contains(&idr)
                {
                    pending.push(idr);
                }
            }
            if !ready.is_empty() {
                return Ok(ready);
            }
            match (pending.is_empty(), earliest) {
                (false, deadline) => self.wait_fetches(&pending, deadline)?,
                (true, Some(t)) => self.sleep_until(t)?,
                (true, None) => return Err(deadlock()),
            }
        }
    }
}

/// Only an HTTP response whose request body was never finished can be "not ready" without a
/// clock to wait for: nothing in this invocation could ever make it ready.
fn deadlock() -> wasmtime::Error {
    trap("waiting for an HTTP response whose request body is not finished (call outgoing-body.finish before awaiting the response)")
}

impl io::poll::HostPollable for Invocation {
    fn ready(&mut self, p: Resource<Pollable>) -> wasmtime::Result<bool> {
        let p = match self.get(&p)? {
            Pollable::Ready => return Ok(true),
            Pollable::Deadline(t) => Pollable::Deadline(*t),
            Pollable::Response(r) => Pollable::Response(*r),
        };
        self.pollable_ready(&p)
    }

    fn block(&mut self, p: Resource<Pollable>) -> wasmtime::Result<()> {
        let p = match self.get(&p)? {
            Pollable::Ready => return Ok(()),
            Pollable::Deadline(t) => Pollable::Deadline(*t),
            Pollable::Response(r) => Pollable::Response(*r),
        };
        loop {
            if self.pollable_ready(&p)? {
                return Ok(());
            }
            match (&p, self.pending_id(&p)?) {
                (Pollable::Deadline(t), _) => return self.sleep_until(*t),
                (_, Some(idr)) => self.wait_fetches(&[idr], None)?,
                _ => return Err(deadlock()),
            }
        }
    }

    fn drop(&mut self, p: Resource<Pollable>) -> wasmtime::Result<()> {
        self.delete(p).map(|_| ())
    }
}

impl io::streams::Host for Invocation {}

impl io::streams::HostInputStream for Invocation {
    fn read(&mut self, s: Resource<InputStream>, len: u64) -> wasmtime::Result<Result<Vec<u8>, StreamError>> {
        Ok(self.get_mut(&s)?.take(len).ok_or(StreamError::Closed))
    }

    fn blocking_read(&mut self, s: Resource<InputStream>, len: u64) -> wasmtime::Result<Result<Vec<u8>, StreamError>> {
        self.read(s, len)
    }

    fn skip(&mut self, s: Resource<InputStream>, len: u64) -> wasmtime::Result<Result<u64, StreamError>> {
        Ok(match &mut self.get_mut(&s)?.0 {
            In::Empty => Err(StreamError::Closed),
            In::Bytes { data, pos } => {
                let n = data.bytes().len().saturating_sub(*pos);
                if n == 0 {
                    Err(StreamError::Closed)
                } else {
                    let k = (n as u64).min(len);
                    *pos += k as usize;
                    Ok(k)
                }
            }
        })
    }

    fn blocking_skip(&mut self, s: Resource<InputStream>, len: u64) -> wasmtime::Result<Result<u64, StreamError>> {
        self.skip(s, len)
    }

    fn subscribe(&mut self, s: Resource<InputStream>) -> wasmtime::Result<Resource<Pollable>> {
        super::tbl(self.table().push_child(Pollable::Ready, &s))
    }

    fn drop(&mut self, s: Resource<InputStream>) -> wasmtime::Result<()> {
        self.delete(s).map(|_| ())
    }
}

impl io::streams::HostOutputStream for Invocation {
    fn check_write(&mut self, s: Resource<OutputStream>) -> wasmtime::Result<Result<u64, StreamError>> {
        Ok(if self.out_closed(&s)? { Err(StreamError::Closed) } else { Ok(WRITE_BUDGET) })
    }

    fn write(&mut self, s: Resource<OutputStream>, contents: Vec<u8>) -> wasmtime::Result<Result<(), StreamError>> {
        if contents.len() as u64 > WRITE_BUDGET {
            return Err(trap("output-stream.write of more than check-write permitted"));
        }
        self.body_write(&s, &contents)
    }

    fn blocking_write_and_flush(&mut self, s: Resource<OutputStream>, contents: Vec<u8>) -> wasmtime::Result<Result<(), StreamError>> {
        // The spec's limit, enforced as Wasmtime's own WASI does.
        if contents.len() > 4096 {
            return Err(trap("buffer too large for blocking-write-and-flush (at most 4096 bytes)"));
        }
        self.body_write(&s, &contents)
    }

    fn flush(&mut self, s: Resource<OutputStream>) -> wasmtime::Result<Result<(), StreamError>> {
        Ok(if self.out_closed(&s)? { Err(StreamError::Closed) } else { Ok(()) })
    }

    fn blocking_flush(&mut self, s: Resource<OutputStream>) -> wasmtime::Result<Result<(), StreamError>> {
        self.flush(s)
    }

    fn subscribe(&mut self, s: Resource<OutputStream>) -> wasmtime::Result<Resource<Pollable>> {
        super::tbl(self.table().push_child(Pollable::Ready, &s))
    }

    fn write_zeroes(&mut self, s: Resource<OutputStream>, len: u64) -> wasmtime::Result<Result<(), StreamError>> {
        if len > WRITE_BUDGET {
            return Err(trap("output-stream.write-zeroes of more than check-write permitted"));
        }
        self.body_write(&s, &vec![0u8; len as usize])
    }

    fn blocking_write_zeroes_and_flush(&mut self, s: Resource<OutputStream>, len: u64) -> wasmtime::Result<Result<(), StreamError>> {
        if len > 4096 {
            return Err(trap("blocking-write-zeroes-and-flush of more than 4096 bytes"));
        }
        self.body_write(&s, &vec![0u8; len as usize])
    }

    fn splice(&mut self, s: Resource<OutputStream>, src: Resource<InputStream>, len: u64) -> wasmtime::Result<Result<u64, StreamError>> {
        if self.out_closed(&s)? {
            return Ok(Err(StreamError::Closed));
        }
        let Some(chunk) = self.get_mut(&src)?.take(len.min(WRITE_BUDGET)) else {
            return Ok(Err(StreamError::Closed));
        };
        let n = chunk.len() as u64;
        Ok(self.body_write(&s, &chunk)?.map(|()| n))
    }

    fn blocking_splice(&mut self, s: Resource<OutputStream>, src: Resource<InputStream>, len: u64) -> wasmtime::Result<Result<u64, StreamError>> {
        self.splice(s, src, len)
    }

    fn drop(&mut self, s: Resource<OutputStream>) -> wasmtime::Result<()> {
        self.delete(s).map(|_| ())
    }
}

// ------------------------------------------------------------------------- wasi:clocks

impl clocks::monotonic_clock::Host for Invocation {
    fn now(&mut self) -> wasmtime::Result<u64> {
        self.clock_ns(CLOCK_MONOTONIC).map_err(|_| trap("clock"))
    }

    fn resolution(&mut self) -> wasmtime::Result<u64> {
        Ok(CLOCK_RES_NS)
    }

    fn subscribe_instant(&mut self, when: u64) -> wasmtime::Result<Resource<Pollable>> {
        self.push(Pollable::Deadline(when))
    }

    fn subscribe_duration(&mut self, d: u64) -> wasmtime::Result<Resource<Pollable>> {
        let t = self.mono_q().saturating_add(d);
        self.push(Pollable::Deadline(t))
    }
}

impl clocks::wall_clock::Host for Invocation {
    fn now(&mut self) -> wasmtime::Result<clocks::wall_clock::Datetime> {
        let t = self.clock_ns(CLOCK_REALTIME).map_err(|_| trap("clock"))?;
        Ok(clocks::wall_clock::Datetime { seconds: t / 1_000_000_000, nanoseconds: (t % 1_000_000_000) as u32 })
    }

    fn resolution(&mut self) -> wasmtime::Result<clocks::wall_clock::Datetime> {
        Ok(clocks::wall_clock::Datetime { seconds: 0, nanoseconds: CLOCK_RES_NS as u32 })
    }
}

// ------------------------------------------------------------------------- wasi:random
// One stream for everything (preview 1 `random_get` included): ChaCha20 keyed by the seed the
// gateway draws for this invocation. "Insecure" is the same CSPRNG; nothing gains by weakening it.

impl Invocation {
    fn random(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        if len > MAX_RANDOM {
            return Err(trap("more than 16 MiB of random bytes in one call"));
        }
        let mut v = vec![0u8; len as usize];
        self.wasi.rng.fill(&mut v);
        Ok(v)
    }

    fn random_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.wasi.rng.fill(&mut b);
        u64::from_le_bytes(b)
    }
}

impl random::random::Host for Invocation {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        self.random(len)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.random_u64())
    }
}

impl random::insecure::Host for Invocation {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        self.random(len)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.random_u64())
    }
}

impl random::insecure_seed::Host for Invocation {
    fn insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok((self.random_u64(), self.random_u64()))
    }
}

// ------------------------------------------------------------------------- wasi:cli

impl cli::environment::Host for Invocation {
    fn get_environment(&mut self) -> wasmtime::Result<Vec<(String, String)>> {
        Ok(self.wasi.environment())
    }

    fn get_arguments(&mut self) -> wasmtime::Result<Vec<String>> {
        Ok(Vec::new())
    }

    /// The bundle is preopened as `/`, so relative paths resolve there, as in preview 1.
    fn initial_cwd(&mut self) -> wasmtime::Result<Option<String>> {
        Ok(Some("/".to_string()))
    }
}

impl cli::exit::Host for Invocation {
    fn exit(&mut self, status: Result<(), ()>) -> wasmtime::Result<()> {
        self.exit_with_code(if status.is_ok() { 0 } else { 1 })
    }

    fn exit_with_code(&mut self, code: u8) -> wasmtime::Result<()> {
        self.wasi.exit = Some(code as i32);
        Err(trap(alloc::format!("exit({code})")))
    }
}

impl cli::stdin::Host for Invocation {
    fn get_stdin(&mut self) -> wasmtime::Result<Resource<InputStream>> {
        self.push(InputStream::empty())
    }
}

impl cli::stdout::Host for Invocation {
    fn get_stdout(&mut self) -> wasmtime::Result<Resource<OutputStream>> {
        self.push(OutputStream::Stdio(0))
    }
}

impl cli::stderr::Host for Invocation {
    fn get_stderr(&mut self) -> wasmtime::Result<Resource<OutputStream>> {
        self.push(OutputStream::Stdio(1))
    }
}

impl cli::terminal_input::Host for Invocation {}
impl cli::terminal_input::HostTerminalInput for Invocation {
    fn drop(&mut self, t: Resource<Terminal>) -> wasmtime::Result<()> {
        self.delete(t).map(|_| ())
    }
}
impl cli::terminal_output::Host for Invocation {}
impl cli::terminal_output::HostTerminalOutput for Invocation {
    fn drop(&mut self, t: Resource<Terminal>) -> wasmtime::Result<()> {
        self.delete(t).map(|_| ())
    }
}
impl cli::terminal_stdin::Host for Invocation {
    fn get_terminal_stdin(&mut self) -> wasmtime::Result<Option<Resource<Terminal>>> {
        Ok(None)
    }
}
impl cli::terminal_stdout::Host for Invocation {
    fn get_terminal_stdout(&mut self) -> wasmtime::Result<Option<Resource<Terminal>>> {
        Ok(None)
    }
}
impl cli::terminal_stderr::Host for Invocation {
    fn get_terminal_stderr(&mut self) -> wasmtime::Result<Option<Resource<Terminal>>> {
        Ok(None)
    }
}
