// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `FND_RUNNER=cell:<fnd-oprun.wasm|.cwasm>`: every op runs in a cell of its own — a fresh
//! instance of the `fnd-oprun` module (guest/fnd-oprun) in the Spark runtime (`spark-core`, the
//! code the seL4 cells run), with the op's code and `{args, rows, me}` as its only input, a CPU,
//! wall and memory budget, and no host calls: the module imports no `kv`/`fetch`/`space`
//! function, and whatever call it could still make is refused here. On seL4 the guardian PD
//! hands the same bytes to the cell manager and gets the same answer back (M1_SPEC §9; the data
//! service's §16.1 item 3); here the guardian and the runtime are one process and the wall
//! between them is Wasmtime's sandbox — the emulator of that path. `POST /v1/run` code stays
//! in-process (`uno-jsrun`): it calls the guardian back, which a cell cannot.
//!
//! One instance per op, nothing kept between ops: a hostile op burns its own budget and leaves
//! nothing behind. The budgets stop it twice — boa's instruction count inside the cell (the
//! `instructions` the request carries, `FND_OP_INSTRUCTIONS`) and the runtime's epoch deadline
//! outside it (`FND_CELL_CPU_MS`, `FND_CELL_WALL_MS`), the memory ceiling (`FND_CELL_MEM_MIB`)
//! by the store limiter. Any stop is `422 op_failed` for the caller, with the reason.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use spark_core::host::{Artifact, Clock, HostIo, Prepared, Request, Runner};
use spark_core::vfs::Bundle;
use spark_core::wt::CodePlacement;
use spark_proto::{ErrCode, HostCall, HostResult, InvokeLimits, Outcome};
use uno_guardian::{OpRunner, RunError};

fn now_ns() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}
const CLOCK: Clock = Clock { now: now_ns, ticks_per_sec: 1_000_000_000 };

/// The op cell's host side: nothing. Every host call is refused (the module makes none), a wait
/// passes (the runtime caps it by the wall budget), log lines are kept for the error text.
#[derive(Default)]
struct Sealed {
    log: Vec<String>,
}

impl HostIo for Sealed {
    fn call(&mut self, _call: HostCall, _wall_left_us: u64) -> HostResult {
        Err(ErrCode::Denied)
    }
    fn log(&mut self, _level: u8, text: &[u8]) {
        if self.log.len() < 20 {
            self.log.push(String::from_utf8_lossy(text).chars().take(500).collect());
        }
    }
    fn wait(&mut self, us: u64) {
        std::thread::sleep(Duration::from_micros(us));
    }
}

/// Ops in cells of their own; `Send + Sync`: the guardian runs ops of different spaces at once.
pub struct CellOps {
    runner: Runner,
    prepared: Prepared,
    /// Stops the epoch ticker when the runner goes.
    ticking: Arc<AtomicBool>,
    pub limits: InvokeLimits,
    /// boa's instruction budget inside the cell; `None`: the module's default (`Limits::OP`).
    pub instructions: Option<u64>,
    seq: AtomicU64,
    /// Counters for the log: ops run, their CPU (µs, guest code), stops by budget.
    pub runs: AtomicU64,
    pub cpu_us: AtomicU64,
    pub stopped: AtomicU64,
}

impl CellOps {
    /// Defaults: 100 ms of CPU and 500 ms of wall for one op (a cold boa context inside the
    /// cell is ~10–30 ms of it in a native build; an op is a few lines), 128 MiB of memory.
    pub const LIMITS: InvokeLimits = InvokeLimits { cpu_us: 100_000, wall_us: 500_000, mem_bytes: 128 << 20 };

    /// Loads the module: a `.wasm` is compiled here (Cranelift, the runtime's own settings), a
    /// `.cwasm` from `wasmtime compile` with the cell system's flags (`spark-deploy`) is mapped
    /// as is. Checked and linked once; every op then gets a fresh instance.
    pub fn open(path: &Path, limits: InvokeLimits, instructions: Option<u64>) -> Result<CellOps, String> {
        let t = Instant::now();
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let runner = Runner::new(&CodePlacement::Os).map_err(|e| format!("spark runtime: {e:#}"))?;
        let artifact = if wasmtime::Engine::detect_precompiled(&bytes).is_some() {
            // SAFETY: a precompiled artifact is trusted code of this deployment, as in spark-cell-sim.
            unsafe { runner.load_any_os(&bytes) }.map_err(|e| format!("{}: {e:#}", path.display()))?
        } else {
            Artifact::Module(wasmtime::Module::new(runner.engine(), &bytes).map_err(|e| format!("{}: {e:#}", path.display()))?)
        };
        let prepared = runner.prepare_any(&artifact, Bundle::empty()).map_err(|e| format!("{}: {e}", path.display()))?;
        // The epoch ticker: every millisecond the engine's epoch advances and a running cell gets
        // its deadline callback (CPU and wall checks) — as the cell manager's watchdog does on
        // seL4 and spark-cell-sim does natively.
        let ticking = Arc::new(AtomicBool::new(true));
        let (engine, flag) = (runner.engine().clone(), ticking.clone());
        std::thread::Builder::new()
            .name("fnd-op-cell-ticker".into())
            .spawn(move || {
                while flag.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(1));
                    engine.increment_epoch();
                }
            })
            .map_err(|e| format!("op cell ticker: {e}"))?;
        eprintln!("[fnd] op cell {} ({} KiB) ready in {} ms", path.display(), bytes.len() / 1024, t.elapsed().as_millis());
        Ok(CellOps {
            runner,
            prepared,
            ticking,
            limits,
            instructions,
            seq: AtomicU64::new(0),
            runs: AtomicU64::new(0),
            cpu_us: AtomicU64::new(0),
            stopped: AtomicU64::new(0),
        })
    }

    /// The imports of a module at `path` that are not the cell ABI's basics (`req_*`, `buf_*`,
    /// `respond`, `log`, WASI): a module with none of them cannot reach anything but its input.
    pub fn foreign_imports(path: &Path) -> Result<Vec<String>, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let engine = wasmtime::Engine::default();
        let m = wasmtime::Module::new(&engine, &bytes).map_err(|e| format!("{}: {e:#}", path.display()))?;
        Ok(m.imports()
            .filter(|i| i.module() != "wasi_snapshot_preview1")
            .map(|i| i.name().to_string())
            .filter(|n| !matches!(n.as_str(), "log" | "buf_len" | "buf_read" | "buf_drop" | "req_head" | "req_body" | "respond"))
            .collect())
    }
}

impl Drop for CellOps {
    fn drop(&mut self) {
        self.ticking.store(false, Ordering::Relaxed);
    }
}

impl OpRunner for CellOps {
    fn run(&self, lang: &str, code_hash: &str, code: &str, input: &Value) -> Result<Value, RunError> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let body = json!({"lang": lang, "code_hash": code_hash, "code": code, "input": input, "instructions": self.instructions}).to_string().into_bytes();
        let head = br#"{"method":"POST","url":"https://fnd-oprun.cell/op","headers":[["content-type","application/json"]]}"#.to_vec();
        let realtime_ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        // The cell's `random_get` key: fresh per op (an op is deterministic by contract anyway).
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_le_bytes());
        seed[8..16].copy_from_slice(&realtime_ns.to_le_bytes());
        seed[16..24].copy_from_slice(&now_ns().to_le_bytes());
        let req = Request { head, body, seed, realtime_ns, env: Vec::new() };
        let fin = self.runner.invoke(&self.prepared, Box::new(Sealed::default()), CLOCK, self.limits.clone(), req);
        self.runs.fetch_add(1, Ordering::Relaxed);
        self.cpu_us.fetch_add(fin.usage.cpu_us, Ordering::Relaxed);
        let stopped = |what: String| {
            self.stopped.fetch_add(1, Ordering::Relaxed);
            Err(RunError::Failed(what))
        };
        match fin.outcome {
            Outcome::Ok => {
                let Some((head, body)) = fin.response else {
                    return Err(RunError::Failed("the op cell answered nothing".into()));
                };
                let status = serde_json::from_slice::<Value>(&head).ok().and_then(|h| h["status"].as_u64()).unwrap_or(0);
                let v: Value = serde_json::from_slice(&body).map_err(|e| RunError::Failed(format!("op cell answer: {e}")))?;
                if status == 200 {
                    Ok(v)
                } else {
                    Err(RunError::Failed(format!("op cell {status}: {}", v["message"].as_str().unwrap_or(&v.to_string()))))
                }
            }
            Outcome::CpuLimit => stopped(format!("op cell: the CPU budget of {} ms is spent", self.limits.cpu_us / 1000)),
            Outcome::WallLimit => stopped(format!("op cell: the wall budget of {} ms is spent", self.limits.wall_us / 1000)),
            Outcome::Oom => stopped(format!("op cell: the memory ceiling of {} MiB is hit", self.limits.mem_bytes >> 20)),
            Outcome::Trap => stopped(format!("op cell trapped: {}", fin.error.unwrap_or_default())),
            Outcome::NoResponse => Err(RunError::Failed("op cell: no answer".into())),
            Outcome::Cancelled | Outcome::Unavailable => Err(RunError::Unavailable("op cell: not run".into())),
        }
    }
}
