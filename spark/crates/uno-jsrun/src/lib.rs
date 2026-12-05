// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! JS for the Foundation guardian on the boa interpreter, in-process (strategy/foundation/
//! CELL_SPIKE.md §3 A): a Spark cell cannot `fetch` its own node, so op cells and the code of
//! the guardian's `POST /v1/run` run inside the guardian — the same crate on host N (native) and
//! host S (Spark cell, `wasm32-wasip1`).
//!
//! - [`JsOps`] — [`OpRunner`]: the op's Spark function (`uno_guardian_core::ops::wrap_js` around
//!   `export function check/apply`) on `{args, rows, me}` → `{ok, set}` | `{ok: false, error}`.
//!   No host functions: `fetch` throws, nothing but the rows it was given.
//! - [`JsUpstream`] — [`Upstream`]: user code (`export default { fetch(request) }`) on POST `/`
//!   with `{input, ticket, api}` (docs-draft/quickstart-run.md §6). Its `fetch` reaches only URLs
//!   under `api`, served in-process by the guardian's `loopback` with the narrowed ticket; any
//!   other URL is a `TypeError`, as a network error would be.
//!
//! Every run is a fresh context with an instruction budget (boa's `fuzz` switch), a loop
//! iteration limit and a recursion limit; a `while (true)` ends as `too_heavy`. The wall budget is
//! checked at every `fetch` (boa cannot be interrupted from outside; the instruction budget is
//! what bounds pure compute). `console.log` lines are collected: [`take_console`].
use boa_engine::builtins::promise::PromiseState;
use boa_engine::context::ContextBuilder;
use boa_engine::object::ObjectInitializer;
use boa_engine::property::Attribute;
use boa_engine::job::{FutureJob, JobQueue, NativeJob};
use boa_engine::{Context, JsError, JsNativeError, JsNativeErrorKind, JsResult, JsString, JsValue, Module, NativeFunction, Source, js_string};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};
use uno_guardian_core::{OpRunner, RunError as GRunError, Upstream, UpstreamReply};

/// Budgets of one run.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytecode instructions for the whole run (module, `fetch`, every promise job).
    pub instructions: usize,
    /// Iterations of any one loop. Inside async code boa swallows this limit (the await
    /// continuation drops the error: the answer just never settles), so the instruction budget
    /// is what stops a runaway loop; this one is a backstop for sync code.
    pub loop_iterations: u64,
    pub recursion: usize,
    /// Checked at every `fetch` and after the run.
    pub wall: Duration,
    pub console_lines: usize,
    pub console_bytes: usize,
}

impl Limits {
    /// An op: a few lines of arithmetic on a handful of rows.
    pub const OP: Limits = Limits {
        instructions: 2_000_000,
        loop_iterations: 10_000_000,
        recursion: 256,
        wall: Duration::from_millis(50),
        console_lines: 50,
        console_bytes: 4096,
    };
    /// User code of `/v1/run`: reads through the API and computes an answer.
    pub const RUN: Limits = Limits {
        instructions: 20_000_000,
        loop_iterations: 100_000_000,
        recursion: 512,
        wall: Duration::from_secs(5),
        console_lines: 200,
        console_bytes: 16384,
    };
}

/// What the code's `fetch` asked for.
#[derive(Debug, Clone)]
pub struct FetchRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct FetchReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// The host side of `fetch`; `Err` reaches the code as a `TypeError`.
pub type Fetch<'a> = &'a dyn Fn(FetchRequest) -> Result<FetchReply, String>;

/// A [`Fetch`] with its lifetime erased, kept in [`RUNS`] only while its `run_function` is on the
/// stack (pushed on entry, popped before return).
type RawFetch = *const (dyn Fn(FetchRequest) -> Result<FetchReply, String> + 'static);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// Does not parse or link.
    Syntax(String),
    /// The code threw, or its module did.
    Threw(String),
    /// An instruction, loop, recursion or wall budget ran out.
    TooHeavy(String),
    /// The answer promise never settled.
    NoAnswer,
    Internal(String),
}

impl RunError {
    pub fn code(&self) -> &'static str {
        match self {
            RunError::Syntax(_) => "build_failed",
            RunError::Threw(_) => "run_threw",
            RunError::TooHeavy(_) => "too_heavy",
            RunError::NoAnswer => "no_answer",
            RunError::Internal(_) => "internal",
        }
    }
    pub fn message(&self) -> String {
        match self {
            RunError::Syntax(m) | RunError::Threw(m) | RunError::TooHeavy(m) | RunError::Internal(m) => m.clone(),
            RunError::NoAnswer => "the function's answer never settled (a recursion limit hit inside async code ends the same way)".into(),
        }
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

/// The function's answer.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: u16,
    pub content_type: Option<String>,
    /// All headers of the Response (lowercase names), content-type included.
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub wall_us: u64,
}

// ---------------------------------------------------------------- per-run state

struct Run {
    fetch: Option<RawFetch>,
    console: Vec<String>,
    console_bytes: usize,
    limits: Limits,
    started: Instant,
}

thread_local! {
    /// The innermost run (a `fetch` of user code can reach an op: runs nest).
    static RUNS: RefCell<Vec<Run>> = const { RefCell::new(Vec::new()) };
    /// Console of the last finished outermost run.
    static LAST_CONSOLE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// `console.*` lines of the last finished top-level run on this thread (and clears them). The
/// cell sends them in a header so the function's answer stays as is.
pub fn take_console() -> Vec<String> {
    LAST_CONSOLE.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// Request/Response/Headers/fetch for user code, minified on purpose: boa's parser and compiler
/// cost ~0.2 µs per byte of source and `class` costs more again (as readable classes this was
/// ~0.55 ms a run natively, ~2 ms in a seL4 cell). `console` is native (`install_console`).
const PRELUDE: &str = r#"function Headers(h){this.m={};if(h){var e=h instanceof Headers?Object.entries(h.m):Array.isArray(h)?h:Object.entries(h);for(var i=0;i<e.length;i++)this.m[(e[i][0]+'').toLowerCase()]=e[i][1]+''}}
Headers.prototype={get:function(k){var v=this.m[(k+'').toLowerCase()];return v===undefined?null:v},set:function(k,v){this.m[(k+'').toLowerCase()]=v+''},has:function(k){return(k+'').toLowerCase()in this.m}};
var __B={text:function(){return Promise.resolve(this._b)},json:function(){var b=this._b;return new Promise(function(r){r(JSON.parse(b))})}};
function __T(b){return b==null?'':typeof b=='string'?b:JSON.stringify(b)}
function Response(b,i){i=i||{};this._b=__T(b);this.status=i.status||200;this.ok=this.status>199&&this.status<300;this.headers=new Headers(i.headers)}
Response.prototype=Object.create(__B);
Response.json=function(v,i){i=i||{};var h=new Headers(i.headers);h.has('content-type')||h.set('content-type','application/json');return new Response(JSON.stringify(v),{status:i.status,headers:h})};
function Request(u,i){i=i||{};this.url=u+'';this.method=(i.method||'GET').toUpperCase();this.headers=new Headers(i.headers);this._b=__T(i.body)}
Request.prototype=Object.create(__B);
function fetch(u,i){return new Promise(function(s){var r=u instanceof Request&&!i?u:new Request(u instanceof Request?u.url:u,i),o=JSON.parse(__host_fetch(r.url,r.method,JSON.stringify(Object.entries(r.headers.m)),r._b));if(o.error)throw new TypeError('NetworkError when attempting to fetch resource: '+o.error);s(new Response(o.body,{status:o.status,headers:o.headers}))})}"#;

const DRIVER: &str = r#"globalThis.__out = null; globalThis.__err = null;
(async () => {
  if (!__mod || typeof __mod.fetch !== 'function') throw new TypeError('the module has no default export with fetch(request)');
  const r = await __mod.fetch(new Request('https://run.local/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: __body }), {});
  if (!(r instanceof Response)) throw new TypeError('fetch(request) must return a Response');
  return { status: r.status, ct: r.headers.get('content-type'), h: Object.entries(r.headers.m), body: await r.text() };
})().then(v => { globalThis.__out = JSON.stringify(v); }, e => { globalThis.__err = String((e && e.stack) || e); });"#;

fn arg(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<String> {
    Ok(args.get(i).cloned().unwrap_or_default().to_string(ctx)?.to_std_string_escaped())
}

/// `console.log` and friends, native (no JS to compile per run): strings as they are, the rest as
/// JSON (or its string form when JSON has none), joined by spaces.
fn console_line(level: &str, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let mut parts = Vec::with_capacity(args.len());
    for a in args {
        parts.push(match a.as_string() {
            Some(s) => s.to_std_string_escaped(),
            None => match a.to_json(ctx) {
                Ok(v) if !a.is_undefined() && !a.is_callable() => v.to_string(),
                _ => a.display().to_string(),
            },
        });
    }
    push_console(level, parts.join(" "));
    Ok(JsValue::undefined())
}

macro_rules! console_fn {
    ($name:ident, $level:literal) => {
        fn $name(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
            console_line($level, args, ctx)
        }
    };
}
console_fn!(console_log, "log");
console_fn!(console_info, "info");
console_fn!(console_warn, "warn");
console_fn!(console_error, "error");
console_fn!(console_debug, "debug");

fn install_console(ctx: &mut Context) -> JsResult<()> {
    let c = ObjectInitializer::new(ctx)
        .function(NativeFunction::from_fn_ptr(console_log), js_string!("log"), 0)
        .function(NativeFunction::from_fn_ptr(console_info), js_string!("info"), 0)
        .function(NativeFunction::from_fn_ptr(console_warn), js_string!("warn"), 0)
        .function(NativeFunction::from_fn_ptr(console_error), js_string!("error"), 0)
        .function(NativeFunction::from_fn_ptr(console_debug), js_string!("debug"), 0)
        .build();
    ctx.register_global_property(js_string!("console"), c, Attribute::all())
}

fn push_console(level: &str, line: String) {
    RUNS.with(|r| {
        if let Some(run) = r.borrow_mut().last_mut() {
            if run.console.len() < run.limits.console_lines && run.console_bytes + line.len() <= run.limits.console_bytes {
                run.console_bytes += line.len();
                run.console.push(if level == "log" { line } else { format!("[{level}] {line}") });
            }
        }
    });
}

fn host_fetch(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let url = arg(args, 0, ctx)?;
    let method = arg(args, 1, ctx)?;
    let headers: Vec<(String, String)> = serde_json::from_str(&arg(args, 2, ctx)?).unwrap_or_default();
    let body = arg(args, 3, ctx)?;
    let (fetch, over) = RUNS.with(|r| {
        let r = r.borrow();
        let run = r.last();
        (run.and_then(|x| x.fetch), run.is_some_and(|x| x.started.elapsed() > x.limits.wall))
    });
    if over {
        // Uncatchable: the code cannot swallow it and go on.
        return Err(JsNativeError::no_instructions_remain().into());
    }
    let out = match fetch {
        None => json!({"error": "no network here"}),
        // SAFETY: the pointer comes from the `Fetch` borrowed by the `run_function` whose run is the
        // innermost one; that call is still on the stack (this native function runs inside it).
        Some(f) => match unsafe { &*f }(FetchRequest { url, method, headers, body }) {
            Ok(r) => json!({"status": r.status, "headers": r.headers, "body": r.body}),
            Err(e) => json!({"error": e}),
        },
    };
    Ok(JsValue::from(JsString::from(out.to_string().as_str())))
}

/// A job queue that remembers why a job failed (boa's `SimpleJobQueue` drops the error).
#[derive(Default)]
struct Jobs {
    q: RefCell<VecDeque<NativeJob>>,
    failed: RefCell<Option<JsError>>,
}

impl JobQueue for Jobs {
    fn enqueue_promise_job(&self, job: NativeJob, _: &mut Context) {
        self.q.borrow_mut().push_back(job);
    }
    fn run_jobs(&self, ctx: &mut Context) {
        loop {
            let Some(job) = self.q.borrow_mut().pop_front() else { return };
            if let Err(e) = job.call(ctx) {
                self.q.borrow_mut().clear();
                *self.failed.borrow_mut() = Some(e);
                return;
            }
        }
    }
    fn enqueue_future_job(&self, _future: FutureJob, _: &mut Context) {
        // No host futures here: fetch answers synchronously.
    }
}

fn limit_error(e: &JsError) -> Option<String> {
    match e.as_native().map(|n| &n.kind) {
        Some(JsNativeErrorKind::NoInstructionsRemain) => Some("instruction or wall budget exhausted".into()),
        Some(JsNativeErrorKind::RuntimeLimit) => Some(e.as_native().map(|n| n.message().to_string()).unwrap_or_default()),
        _ => None,
    }
}

fn threw(e: JsError, ctx: &mut Context) -> RunError {
    if let Some(m) = limit_error(&e) {
        return RunError::TooHeavy(m);
    }
    match e.try_native(ctx) {
        Ok(n) => RunError::Threw(n.to_string()),
        Err(_) => RunError::Threw(e.to_string()),
    }
}

/// The answer never settled. boa drops an uncatchable error inside async code (the await
/// continuation ignores it), so ask the context whether its instruction budget is gone.
fn no_answer(ctx: &mut Context) -> RunError {
    match ctx.eval(Source::from_bytes("0")) {
        Err(e) if limit_error(&e).is_some() => RunError::TooHeavy("instruction budget exhausted".into()),
        _ => RunError::NoAnswer,
    }
}

/// Runs a Spark JS function (`export default { fetch(request) }`) on one `POST /` with `body`.
pub fn run_function(code: &str, body: &str, fetch: Option<Fetch<'_>>, limits: Limits) -> Result<Outcome, RunError> {
    let started = Instant::now();
    // SAFETY: only the lifetime is erased; see `RawFetch`.
    let fetch: Option<RawFetch> = fetch.map(|f| unsafe { std::mem::transmute::<Fetch<'_>, Fetch<'static>>(f) as RawFetch });
    let top = RUNS.with(|r| {
        let mut r = r.borrow_mut();
        r.push(Run { fetch, console: Vec::new(), console_bytes: 0, limits, started });
        r.len() == 1
    });
    let res = run_inner(code, body, limits, started);
    let run = RUNS.with(|r| r.borrow_mut().pop());
    if top {
        if let Some(run) = run {
            LAST_CONSOLE.with(|c| *c.borrow_mut() = run.console);
        }
    }
    res
}

/// A context for user code: natives, console, the prelude.
fn run_context(limits: Limits) -> Result<(Context, Rc<Jobs>), RunError> {
    let (mut ctx, jobs) = context(limits)?;
    let internal = |e: JsError| RunError::Internal(e.to_string());
    ctx.register_global_callable(js_string!("__host_fetch"), 4, NativeFunction::from_fn_ptr(host_fetch)).map_err(internal)?;
    install_console(&mut ctx).map_err(internal)?;
    ctx.eval(Source::from_bytes(PRELUDE)).map_err(|e| RunError::Internal(format!("prelude: {e}")))?;
    Ok((ctx, jobs))
}

/// A context for an op: console only.
fn op_context(limits: Limits) -> Result<(Context, Rc<Jobs>), RunError> {
    let (mut ctx, jobs) = context(limits)?;
    install_console(&mut ctx).map_err(|e| RunError::Internal(e.to_string()))?;
    Ok((ctx, jobs))
}

// ---------------------------------------------------------------- pre-built contexts

/// Instructions the setup of a pre-built context may have used (the prelude is a few thousand).
const SETUP_HEADROOM: usize = 100_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Op,
    Run,
}

thread_local! {
    static WARM: RefCell<Vec<(Kind, Limits, Context, Rc<Jobs>)>> = const { RefCell::new(Vec::new()) };
}

/// Builds one op context and one `/v1/run` context ahead, for the next run of each with these
/// limits. **Only for an instance that serves a single call and is thrown away** — a Spark cell
/// started from a Wizer snapshot taken right after this (guest/uno-guardian-cell): every call
/// then starts with pristine, already set-up contexts. A context is used once and never returns.
pub fn prebuild(op: Limits, run: Limits) -> Result<(), RunError> {
    let (ctx_op, j_op) = op_context(Limits { instructions: op.instructions + SETUP_HEADROOM, ..op })?;
    let (ctx_run, j_run) = run_context(Limits { instructions: run.instructions + SETUP_HEADROOM, ..run })?;
    WARM.with(|w| {
        let mut w = w.borrow_mut();
        w.clear();
        w.push((Kind::Op, op, ctx_op, j_op));
        w.push((Kind::Run, run, ctx_run, j_run));
    });
    Ok(())
}

fn take_warm(kind: Kind, limits: Limits) -> Option<(Context, Rc<Jobs>)> {
    let same = |a: &Limits, b: &Limits| a.instructions == b.instructions && a.loop_iterations == b.loop_iterations && a.recursion == b.recursion;
    WARM.with(|w| {
        let mut w = w.borrow_mut();
        let i = w.iter().position(|(k, l, _, _)| *k == kind && same(l, &limits))?;
        let (_, _, c, j) = w.swap_remove(i);
        Some((c, j))
    })
}

fn run_inner(code: &str, body: &str, limits: Limits, started: Instant) -> Result<Outcome, RunError> {
    let (mut ctx, jobs) = match take_warm(Kind::Run, limits) {
        Some(x) => x,
        None => run_context(limits)?,
    };
    let internal = |e: JsError| RunError::Internal(e.to_string());

    let ns = load(code, &mut ctx, &jobs)?;
    let def = match ns.as_object() {
        Some(o) => o.get(js_string!("default"), &mut ctx).map_err(internal)?,
        None => JsValue::undefined(),
    };
    let g = ctx.global_object();
    g.set(js_string!("__mod"), def, false, &mut ctx).map_err(internal)?;
    g.set(js_string!("__body"), JsValue::from(JsString::from(body)), false, &mut ctx).map_err(internal)?;
    if let Err(e) = ctx.eval(Source::from_bytes(DRIVER)) {
        return Err(threw(e, &mut ctx));
    }
    ctx.run_jobs();
    if let Some(e) = jobs.failed.borrow_mut().take() {
        return Err(threw(e, &mut ctx));
    }
    let err = g.get(js_string!("__err"), &mut ctx).map_err(internal)?;
    if !err.is_null() {
        return Err(RunError::Threw(err.display().to_string()));
    }
    let out = g.get(js_string!("__out"), &mut ctx).map_err(internal)?;
    if out.is_null() {
        return Err(no_answer(&mut ctx));
    }
    if started.elapsed() > limits.wall {
        return Err(RunError::TooHeavy(format!("wall budget {} ms exceeded", limits.wall.as_millis())));
    }
    let s = out.to_string(&mut ctx).map_err(internal)?.to_std_string_escaped();
    let v: Value = serde_json::from_str(&s).map_err(|e| RunError::Internal(e.to_string()))?;
    Ok(Outcome {
        status: v["status"].as_u64().unwrap_or(200) as u16,
        content_type: v["ct"].as_str().map(str::to_string),
        headers: serde_json::from_value(v["h"].clone()).unwrap_or_default(),
        body: v["body"].as_str().unwrap_or("").to_string(),
        wall_us: started.elapsed().as_micros() as u64,
    })
}

// ---------------------------------------------------------------- ops, fast path

/// `check`/`apply` called directly — the contract of `uno_guardian_core::ops::wrap_js`, without the
/// Spark function around it (no Request/Response prelude: ~1 ms less per op natively, ~3 ms in a
/// seL4 cell).
const OP_DRIVER: &str = r#"globalThis.__out = null;
(async () => {
  const { args, rows, me } = __in;
  if (typeof __m.check === 'function') {
    const c = await __m.check({ args, rows, me });
    if (c !== true) return { ok: false, error: 'check_failed', message: typeof c === 'string' ? c : `check returned ${c === undefined ? 'nothing' : JSON.stringify(c)}` };
  }
  if (typeof __m.apply !== 'function') return { ok: false, error: 'op_failed', message: 'the module exports no apply' };
  const set = await __m.apply({ args, rows, me });
  if (set === null || typeof set !== 'object' || Array.isArray(set)) return { ok: false, error: 'op_failed', message: 'apply must return an object' };
  return { ok: true, set };
})().then(v => { globalThis.__out = JSON.stringify(v); }, e => { globalThis.__out = JSON.stringify({ ok: false, error: 'op_failed', message: String((e && e.message) || e) }); });"#;

/// The op's own source when `code` is exactly `wrap_js(source)`.
fn op_source(code: &str) -> Option<&str> {
    code.strip_suffix(uno_guardian_core::ops::wrap_js("").as_str())
}

/// Runs an op's module (`export function check/apply`) on `input`; the answer as `wrap_js` gives it.
pub fn run_op(source: &str, input: &Value, limits: Limits) -> Result<Value, RunError> {
    let started = Instant::now();
    RUNS.with(|r| r.borrow_mut().push(Run { fetch: None, console: Vec::new(), console_bytes: 0, limits, started }));
    let res = run_op_inner(source, input, limits, started);
    RUNS.with(|r| r.borrow_mut().pop());
    res
}

fn context(limits: Limits) -> Result<(Context, Rc<Jobs>), RunError> {
    let jobs = Rc::new(Jobs::default());
    let mut ctx = ContextBuilder::new()
        .job_queue(jobs.clone())
        .instructions_remaining(limits.instructions)
        .build()
        .map_err(|e| RunError::Internal(e.to_string()))?;
    ctx.runtime_limits_mut().set_loop_iteration_limit(limits.loop_iterations);
    ctx.runtime_limits_mut().set_recursion_limit(limits.recursion);
    Ok((ctx, jobs))
}

/// Parse, link and evaluate a module; its namespace.
fn load(code: &str, ctx: &mut Context, jobs: &Jobs) -> Result<JsValue, RunError> {
    let module = Module::parse(Source::from_bytes(code), None, ctx).map_err(|e| RunError::Syntax(e.to_string()))?;
    let p = module.load_link_evaluate(ctx);
    ctx.run_jobs();
    if let Some(e) = jobs.failed.borrow_mut().take() {
        return Err(threw(e, ctx));
    }
    match p.state() {
        PromiseState::Rejected(e) => Err(match threw(JsError::from_opaque(e), ctx) {
            RunError::Threw(m) if m.starts_with("SyntaxError") || m.contains("ReferenceError: could not find export") => RunError::Syntax(m),
            other => other,
        }),
        PromiseState::Pending => Err(no_answer(ctx)),
        PromiseState::Fulfilled(_) => Ok(module.namespace(ctx).into()),
    }
}

fn run_op_inner(source: &str, input: &Value, limits: Limits, started: Instant) -> Result<Value, RunError> {
    let (mut ctx, jobs) = match take_warm(Kind::Op, limits) {
        Some(x) => x,
        None => op_context(limits)?,
    };
    let internal = |e: JsError| RunError::Internal(e.to_string());
    let ns = load(source, &mut ctx, &jobs)?;
    let input = JsValue::from_json(input, &mut ctx).map_err(internal)?;
    let g = ctx.global_object();
    g.set(js_string!("__m"), ns, false, &mut ctx).map_err(internal)?;
    g.set(js_string!("__in"), input, false, &mut ctx).map_err(internal)?;
    if let Err(e) = ctx.eval(Source::from_bytes(OP_DRIVER)) {
        return Err(threw(e, &mut ctx));
    }
    ctx.run_jobs();
    if let Some(e) = jobs.failed.borrow_mut().take() {
        return Err(threw(e, &mut ctx));
    }
    let out = g.get(js_string!("__out"), &mut ctx).map_err(internal)?;
    if out.is_null() {
        return Err(no_answer(&mut ctx));
    }
    if started.elapsed() > limits.wall {
        return Err(RunError::TooHeavy(format!("wall budget {} ms exceeded", limits.wall.as_millis())));
    }
    let s = out.to_string(&mut ctx).map_err(internal)?.to_std_string_escaped();
    serde_json::from_str(&s).map_err(|e| RunError::Internal(e.to_string()))
}

// ---------------------------------------------------------------- OpRunner

/// Op cells in-process. `code` is the wrapped Spark function the guardian stores (`wrap_js`).
pub struct JsOps {
    pub limits: Limits,
}

impl Default for JsOps {
    fn default() -> Self {
        JsOps { limits: Limits::OP }
    }
}

impl OpRunner for JsOps {
    fn run(&self, lang: &str, _code_hash: &str, code: &str, input: &Value) -> Result<Value, GRunError> {
        if lang != "js" {
            return Err(GRunError::Failed(format!("ops in the guardian run js only, not {lang}")));
        }
        if let Some(source) = op_source(code) {
            return run_op(source, input, self.limits).map_err(|e| GRunError::Failed(e.to_string()));
        }
        let o = run_function(code, &input.to_string(), None, self.limits).map_err(|e| GRunError::Failed(e.to_string()))?;
        if o.status != 200 {
            return Err(GRunError::Failed(format!("op cell {}: {}", o.status, o.body)));
        }
        serde_json::from_str(&o.body).map_err(|e| GRunError::Failed(format!("op cell answer: {e}")))
    }
}

// ---------------------------------------------------------------- Upstream

/// User code of the guardian's `POST /v1/run`, in-process; its `fetch` under `api` goes to the
/// guardian's `loopback`.
pub struct JsUpstream {
    pub limits: Limits,
}

impl Default for JsUpstream {
    fn default() -> Self {
        JsUpstream { limits: Limits::RUN }
    }
}

/// `https://h/x` → `https://h`.
fn origin(url: &str) -> &str {
    let after = url.find("://").map(|i| i + 3).unwrap_or(0);
    match url[after..].find('/') {
        Some(i) => &url[..after + i],
        None => url,
    }
}

/// `url` is `api` or below it (`api` + `/`, `?` or `#` …).
fn under(url: &str, api: &str) -> bool {
    let api = api.trim_end_matches('/');
    url.strip_prefix(api).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

impl Upstream for JsUpstream {
    fn run(&self, lang: &str, code: &str, body: &[u8], loopback: &dyn Fn(&uno_guardian_core::Request) -> uno_guardian_core::Response) -> Result<UpstreamReply, GRunError> {
        if lang != "js" {
            return Err(GRunError::Failed(format!("the guardian runs js code only, not {lang}")));
        }
        let b: Value = serde_json::from_slice(body).map_err(|e| GRunError::Failed(format!("run body: {e}")))?;
        let ticket = b["ticket"].as_str().unwrap_or_default().to_string();
        let api = b["api"].as_str().unwrap_or_default().trim_end_matches('/').to_string();
        let fetch = |r: FetchRequest| -> Result<FetchReply, String> {
            if api.is_empty() || !under(&r.url, &api) {
                return Err(format!("only the Spaces API ({api}) is reachable from this code"));
            }
            let rest = &r.url[origin(&api).len()..];
            let rest = rest.split('#').next().unwrap_or("");
            let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
            // Always the narrowed ticket the code was given, whatever it put there.
            let mut headers: Vec<(String, String)> = r.headers.into_iter().filter(|(k, _)| !k.eq_ignore_ascii_case("authorization")).collect();
            headers.push(("authorization".into(), format!("Bearer {ticket}")));
            let resp = loopback(&uno_guardian_core::Request {
                method: r.method,
                path: if path.is_empty() { "/".into() } else { path.into() },
                query: query.into(),
                headers,
                body: r.body.into_bytes(),
            });
            Ok(FetchReply { status: resp.status, headers: resp.headers, body: String::from_utf8_lossy(&resp.body).into_owned() })
        };
        // The function's answer as is; code that fails is the guardian's `422 op_failed` (the
        // console stays readable through `take_console`, the hosts' `x-run-console`).
        match run_function(code, &String::from_utf8_lossy(body), Some(&fetch), self.limits) {
            Ok(o) => Ok(UpstreamReply { status: o.status, content_type: o.content_type, headers: o.headers, body: o.body.into_bytes() }),
            Err(RunError::Threw(m)) => Err(GRunError::Failed(m)),
            Err(e) => Err(GRunError::Failed(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests;
