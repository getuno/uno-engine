// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared language runtimes (docs/SHARED_RUNTIME.md): one engine artifact per language for every
//! JS or Python app of a system, the app itself a small bundle the runtime loads at start-up.
//!
//! * The runtime is built from the repository's toolchain (`tools/js/build.mjs --runtime`,
//!   `tools/py/build.py --runtime`) in the same jail as a participant's build, goes through the
//!   signer's deploy check and pinned compiler ([`spark_signer::BuildSigner::compile_runtime`]) and
//!   is kept in memory. The toolchain's output (`.wasm`, Python's base bundle) is cached on disk
//!   under `<work_dir>/runtimes/`, keyed by the hash of the files it is made from, and so is the
//!   compiled code, under the signer's seal ([`spark_signer::BuildSigner::compile_runtime_cached`]):
//!   a restart of the builder takes the same artifact back without compiling (the apps' first
//!   calls do not wait a minute for it), and the cell system keeps the engine it already has.
//! * Every app build runs the runtime's loader once on this host ([`Runtimes::probe`]): an
//!   exception in the app's top-level code (syntax, `ReferenceError`, a failed import) is the
//!   participant's build error, as it is with the per-app snapshot.
use crate::lang::{self, base_cmd};
use crate::sandbox::{self, Killed};
use crate::{BuildError, BuilderConfig, SourceKind};
use sha2::{Digest, Sha256};
use spark_core::host::{Artifact, Clock, HostIo, Runner};
use spark_core::vfs::Bundle;
use spark_deploy::Compiler;
use spark_proto::{ErrCode, HostCall, HostResult, InvokeLimits, Outcome};
use spark_signer::{BuildSigner, Runtime};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// One language's runtime: the signed-path artifact for the cells and, for the build-time probe,
/// the same component compiled for this host with its base bundle.
pub struct LangRuntime {
    pub cell: Runtime,
    /// The same runtime compiled and checked for this host, as a signable runtime
    /// (`BuilderConfig::host_twin` with cells on another target; `None` otherwise).
    pub twin: Option<Runtime>,
    host: Artifact,
    base: Option<Bundle>,
    /// How long building it took (toolchain + compiles), for the log.
    pub took: Duration,
    /// All its code came from the cache, nothing was compiled.
    pub cached: bool,
}

pub struct Runtimes {
    runner: Arc<Runner>,
    ready: Mutex<HashMap<SourceKind, Arc<LangRuntime>>>,
    /// One runtime build at a time (they take a minute and a lot of memory).
    building: Mutex<()>,
}

fn now_ns() -> u64 {
    static T0: OnceLock<Instant> = OnceLock::new();
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}
const CLOCK: Clock = Clock { now: now_ns, ticks_per_sec: 1_000_000_000 };

/// The probe's host: no host call is answered (as at build time with the snapshot), the log is
/// kept for the participant's error.
struct ProbeIo(Arc<Mutex<String>>);

impl HostIo for ProbeIo {
    fn call(&mut self, _: HostCall, _: u64) -> HostResult {
        Err(ErrCode::Internal)
    }
    fn log(&mut self, _: u8, text: &[u8]) {
        let mut l = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if l.len() < 16 << 10 {
            l.push_str(&String::from_utf8_lossy(text));
            if !l.ends_with('\n') {
                l.push('\n');
            }
        }
    }
    fn wait(&mut self, us: u64) {
        std::thread::sleep(Duration::from_micros(us.min(1_000_000)));
    }
}

/// The files a runtime is made from: their hash names the cached toolchain output.
fn inputs(kind: SourceKind) -> &'static [&'static str] {
    match kind {
        SourceKind::Js => &["tools/js/build.mjs", "tools/js/runtime.js", "tools/js/package-lock.json", "sdk/js", "wit"],
        _ => &["tools/py/build.py", "sdk/python", "wit"],
    }
}

fn hash_tree(h: &mut Sha256, root: &Path, rel: &str) -> Result<(), String> {
    let p = root.join(rel);
    let meta = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    if meta.is_dir() {
        let mut names: Vec<String> = std::fs::read_dir(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.') && n != "__pycache__" && n != "node_modules")
            .collect();
        names.sort();
        for n in names {
            hash_tree(h, root, &format!("{rel}/{n}"))?;
        }
    } else {
        h.update(rel.as_bytes());
        h.update([0]);
        let data = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        h.update((data.len() as u64).to_le_bytes());
        h.update(&data);
    }
    Ok(())
}

fn cache_key(cfg: &BuilderConfig, kind: SourceKind) -> Result<String, String> {
    let mut h = Sha256::new();
    h.update(kind.as_str().as_bytes());
    for rel in inputs(kind) {
        if cfg.tools_root.join(rel).exists() {
            hash_tree(&mut h, &cfg.tools_root, rel)?;
        }
    }
    // componentize-js / componentize-py versions.
    for p in [cfg.tools_root.join("tools/js/node_modules/@bytecodealliance/componentize-js/package.json"), cfg.py_comp.join("pyvenv.cfg")] {
        if let Ok(d) = std::fs::read(&p) {
            h.update(&d);
        }
    }
    Ok(spark_manifest::hex(&h.finalize()[..12]))
}

/// Of the cached runtimes of `kind` from other toolchains (earlier releases), keeps the newest
/// two: a rollback finds its code compiled, and the folder does not grow with every release.
fn prune(root: &Path, kind: SourceKind) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    let prefix = format!("{}-", kind.as_str());
    let mut old: Vec<(std::time::SystemTime, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix)))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    old.sort();
    for (_, p) in old.iter().rev().skip(2) {
        let _ = std::fs::remove_dir_all(p);
    }
}

impl Runtimes {
    pub fn new() -> Result<Runtimes, String> {
        let runner = Arc::new(Runner::new(&spark_core::wt::CodePlacement::Os).map_err(|e| format!("probe engine: {e}"))?);
        // The engine's epoch drives the probe's CPU and wall limits.
        let r = Arc::downgrade(&runner);
        std::thread::Builder::new()
            .name("spark-builder-epoch".into())
            .spawn(move || {
                while let Some(r) = r.upgrade() {
                    r.engine().increment_epoch();
                    drop(r);
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Runtimes { runner, ready: Mutex::new(HashMap::new()), building: Mutex::new(()) })
    }

    /// The runtime of `kind`, built on first use.
    pub fn get(&self, cfg: &BuilderConfig, signer: &BuildSigner, compiler: &Compiler, kind: SourceKind) -> Result<Arc<LangRuntime>, BuildError> {
        if let Some(r) = self.ready.lock().unwrap().get(&kind) {
            return Ok(r.clone());
        }
        let _one = self.building.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = self.ready.lock().unwrap().get(&kind) {
            return Ok(r.clone());
        }
        let r = Arc::new(self.build(cfg, signer, compiler, kind)?);
        eprintln!(
            "[spark-builder] {} shared runtime ready in {} ms{}: {} bytes, sha256 {}",
            kind.as_str(),
            r.took.as_millis(),
            if r.cached { " (compiled code from the cache)" } else { "" },
            r.cell.code().len(),
            spark_manifest::hex(&r.cell.hash())
        );
        self.ready.lock().unwrap().insert(kind, r.clone());
        Ok(r)
    }

    fn build(&self, cfg: &BuilderConfig, signer: &BuildSigner, compiler: &Compiler, kind: SourceKind) -> Result<LangRuntime, BuildError> {
        let t = Instant::now();
        let internal = |e: String| BuildError::Internal(format!("{} shared runtime: {e}", kind.as_str()));
        let key = cache_key(cfg, kind).map_err(internal)?;
        let dir = cfg.work_dir.join("runtimes").join(format!("{}-{key}", kind.as_str()));
        let wasm_path = dir.join("runtime.wasm");
        let base_path = dir.join("base.blob");
        if !dir.join("ok").is_file() {
            prune(&cfg.work_dir.join("runtimes"), kind);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(|e| internal(format!("{}: {e}", dir.display())))?;
            self.toolchain(cfg, &dir, kind)?;
            if kind == SourceKind::Python {
                // A fixed mtime: the same files give the same blob, hence the same artifact hash.
                let base = crate::unpack::bundle_from_dir_at(&dir.join("runtime.bundle"), 0)?;
                std::fs::write(&base_path, base.to_blob()).map_err(|e| internal(e.to_string()))?;
                let _ = std::fs::remove_dir_all(dir.join("runtime.bundle"));
            }
            std::fs::write(dir.join("ok"), b"").map_err(|e| internal(e.to_string()))?;
        }
        let wasm = std::fs::read(&wasm_path).map_err(|e| internal(format!("{}: {e}", wasm_path.display())))?;
        let base_blob = match kind {
            SourceKind::Python => Some(std::fs::read(&base_path).map_err(|e| internal(format!("{}: {e}", base_path.display())))?),
            _ => None,
        };
        let scratch = dir.join("compile");
        // The compiled code is kept next to the toolchain output, one file per target and base
        // under the signer's seal (`compile_runtime_cached`): a restart takes it from there.
        let mut cached = true;
        let mut compile = |c: &Compiler, base: Option<&[u8]>, what: &str| -> Result<Runtime, BuildError> {
            let name = format!("code-{}-{}", c.target.as_deref().unwrap_or("host"), if base.is_some() { "base" } else { "bare" });
            let (rt, hit) = signer.compile_runtime_cached(c, &wasm, base, &scratch, &dir.join(name)).map_err(|e| internal(format!("{what}{e}")))?;
            cached &= hit;
            Ok(rt)
        };
        let cell = compile(compiler, base_blob.as_deref(), "")?;
        // The probe's copy for this host (the cells' target may be another). With a host twin the
        // probe runs the twin's code: one compile for both.
        let mut twin = None;
        let host_cwasm = if compiler.target.is_none() {
            spark_core::package::split(cell.code()).0.to_vec()
        } else if cfg.host_twin {
            let host = Compiler { wasmtime_cli: compiler.wasmtime_cli.clone(), target: None };
            let t = compile(&host, base_blob.as_deref(), "host twin: ")?;
            let code = spark_core::package::split(t.code()).0.to_vec();
            twin = Some(t);
            code
        } else {
            let host = Compiler { wasmtime_cli: compiler.wasmtime_cli.clone(), target: None };
            compile(&host, None, "host: ")?.code().to_vec()
        };
        let _ = std::fs::remove_dir_all(&scratch);
        // SAFETY: compiled by the pinned compiler from the repository's toolchain output, now or at
        // an earlier start (then read back under this signer's seal over these very inputs).
        let host = unsafe { self.runner.load_any_os(&host_cwasm) }.map_err(|e| internal(format!("load: {e}")))?;
        let base = match &base_blob {
            Some(b) => Some(Bundle::from_blob_copied(b).map_err(internal)?),
            None => None,
        };
        Ok(LangRuntime { cell, twin, host, base, took: t.elapsed(), cached })
    }

    fn toolchain(&self, cfg: &BuilderConfig, dir: &Path, kind: SourceKind) -> Result<(), BuildError> {
        let job = dir.join("job");
        std::fs::create_dir_all(&job).map_err(|e| BuildError::Internal(e.to_string()))?;
        let wasm = dir.join("runtime.wasm");
        let mut cmd = match kind {
            SourceKind::Js => {
                let mut c = base_cmd(&cfg.node, cfg, &job, &job)?;
                c.arg(cfg.tools_root.join("tools/js/build.mjs")).arg("--runtime").arg(&wasm);
                c
            }
            _ => {
                let mut c = base_cmd(&cfg.python314, cfg, &job, &job)?;
                c.env("SPARK_PY_COMP", &cfg.py_comp).arg("-I").arg(cfg.tools_root.join("tools/py/build.py")).arg("--runtime").arg(&wasm);
                c
            }
        };
        let _ = &mut cmd;
        let mut j = lang::jail(cfg);
        // Our own build, not a participant's: more room than theirs (it is one per language).
        j.wall = j.wall.max(Duration::from_secs(600));
        j.cpu_secs = j.cpu_secs.max(600);
        let ran = sandbox::run(cmd, &j).map_err(|e| BuildError::Internal(format!("{} runtime toolchain: {e}", kind.as_str())))?;
        let _ = std::fs::remove_dir_all(&job);
        if ran.killed.is_some() || !ran.ok() || !wasm.is_file() {
            let why = match ran.killed {
                Some(Killed::Wall) => "wall-clock limit".to_string(),
                Some(Killed::Memory) => "memory limit".to_string(),
                None => format!("code {:?}, signal {:?}", ran.code, ran.signal),
            };
            let err = String::from_utf8_lossy(&ran.stderr);
            let tail: String = err.chars().rev().take(3000).collect::<Vec<_>>().into_iter().rev().collect();
            return Err(BuildError::Internal(format!("{} shared runtime build failed ({why}): {tail}", kind.as_str())));
        }
        Ok(())
    }

    /// Run the runtime's loader with the app's bundle on this host: `Ok(())` if the app's
    /// top-level code loads; otherwise the participant's error (their exception, from the log).
    pub fn probe(&self, rt: &LangRuntime, app: Bundle, mem_bytes: u64) -> Result<Duration, BuildError> {
        let bundle = spark_core::package::with_base(app, rt.base.as_ref()).map_err(|e| BuildError::Source(format!("the app's files: {e}")))?;
        let prepared = self.runner.prepare_any(&rt.host, bundle).map_err(|e| BuildError::Internal(format!("probe prepare: {e}")))?;
        let log = Arc::new(Mutex::new(String::new()));
        let limits = InvokeLimits { cpu_us: 1_000_000, wall_us: 10_000_000, mem_bytes };
        let t = Instant::now();
        let fin = self.runner.probe_load(&prepared, Box::new(ProbeIo(log.clone())), CLOCK, limits);
        let took = t.elapsed();
        let log = log.lock().unwrap_or_else(|e| e.into_inner()).trim().to_string();
        match fin.outcome {
            Outcome::NoResponse => Ok(took),
            Outcome::CpuLimit | Outcome::WallLimit => Err(BuildError::Code(format!(
                "the module's top-level code did not finish loading in {} s (it runs before every request: keep it short)",
                spark_proto::START_ALLOWANCE_US / 1_000_000
            ))),
            Outcome::Oom => Err(BuildError::Code(format!("the module's top-level code needs more than {} MiB of memory", mem_bytes >> 20))),
            _ => {
                let mut msg = String::from("the module threw while it was loaded (top-level code):\n");
                msg.push_str(&explain_log(if log.is_empty() { fin.error.as_deref().unwrap_or("unknown error") } else { &log }));
                Err(BuildError::Code(msg))
            }
        }
    }
}

/// The app's exception without the runtime's own frames: JS — `runtime.js`'s report up to the
/// engine's repetition of it (`Stack:`); Python — the traceback without the loader's frames.
fn explain_log(log: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut skip_code = false;
    for l in log.lines() {
        let t = l.trim_start();
        if t == "Stack:" || t.starts_with("Redirecting call to abort()") || t.starts_with("thread '") {
            break;
        }
        if skip_code {
            skip_code = false;
            if l.starts_with("    ") && !t.starts_with("File ") {
                continue;
            }
        }
        // JS: the loader and the engine (bundle.js, initializer.js); Python: the runtime entry and
        // importlib's frames.
        if t.contains("bundle.js:") || t.contains("initializer.js:") || t.contains("<frozen ") || (t.starts_with("File \"") && !t.starts_with("File \"/_spark/app/")) {
            skip_code = t.starts_with("File ");
            continue;
        }
        if t.chars().all(|c| c == '^' || c == '~' || c == ' ') && !t.is_empty() {
            continue;
        }
        // The engine repeats the message alone after the report.
        if out.first().is_some_and(|f| f.ends_with(l.trim()) && !l.trim().is_empty()) {
            continue;
        }
        out.push(l);
    }
    let text = out.join("\n").replace("\"/_spark/app/", "\"").replace("@_spark/app.js", "@app.js");
    let text = text.trim();
    if text.is_empty() { log.trim().chars().take(4000).collect() } else { text.chars().take(4000).collect() }
}

/// Where a shared app's code goes in its bundle (tools/js/runtime.js, tools/py/build.py).
pub const RESERVED_DIR: &str = "_spark";

/// The JS step of a shared build: esbuild only (`build.mjs --shared`) to `<bundle>/_spark/app.js`.
/// Returns the CPU it took and esbuild's warnings.
pub fn js_bundle(cfg: &BuilderConfig, job: &Path, src: &Path, entry: &Path, bundle: &Path) -> Result<(PathBuf, Duration, String), BuildError> {
    let out = bundle.join(RESERVED_DIR).join("app.js");
    std::fs::create_dir_all(out.parent().unwrap()).map_err(|e| BuildError::Internal(e.to_string()))?;
    let mut c = base_cmd(&cfg.node, cfg, job, src)?;
    c.arg(cfg.tools_root.join("tools/js/build.mjs")).arg("--shared").arg(entry).arg(&out);
    let (cpu, stderr) = lang::run_cmd(c, cfg, job, SourceKind::Js, &out)?;
    Ok((out, cpu, lang::js_warnings(&stderr, cfg, job)))
}

/// The Python step of a shared build: `build.py --shared` (the app's code to `<bundle>/_spark/app/`,
/// bytecode compiled, syntax checked; `files/` at the root).
pub fn py_bundle(cfg: &BuilderConfig, job: &Path, src: &Path, entry: &Path, files: Option<&Path>, bundle: &Path) -> Result<Duration, BuildError> {
    let app_dir = entry.parent().unwrap_or(src);
    let module = entry.file_stem().and_then(|s| s.to_str()).unwrap_or("app");
    let mut c = base_cmd(&cfg.python314, cfg, job, src)?;
    c.env("SPARK_PY_COMP", &cfg.py_comp).arg("-I").arg(cfg.tools_root.join("tools/py/build.py")).arg("--shared").arg(app_dir).arg(module).arg(bundle);
    if let Some(f) = files {
        c.arg("--files").arg(f);
    }
    lang::run_cmd(c, cfg, job, SourceKind::Python, &bundle.join(RESERVED_DIR).join("app/_spark_module")).map(|r| r.0)
}

/// The participant's `files/` into the bundle's root, as with the per-app build; `_spark/` there
/// is refused (the app's own code).
pub fn copy_files(files: &Path, tree: &Path) -> Result<(), BuildError> {
    if files.join(RESERVED_DIR).exists() {
        return Err(BuildError::Source(format!("files/ has a top-level '{RESERVED_DIR}/': that name is reserved for the app's own code")));
    }
    fn copy(from: &Path, to: &Path) -> Result<(), BuildError> {
        std::fs::create_dir_all(to).map_err(|e| BuildError::Internal(format!("{}: {e}", to.display())))?;
        for e in std::fs::read_dir(from).map_err(|e| BuildError::Internal(format!("{}: {e}", from.display())))? {
            let e = e.map_err(|e| BuildError::Internal(e.to_string()))?;
            let ty = e.file_type().map_err(|e| BuildError::Internal(e.to_string()))?;
            let dst = to.join(e.file_name());
            if ty.is_dir() {
                copy(&e.path(), &dst)?;
            } else if ty.is_file() {
                std::fs::copy(e.path(), &dst).map_err(|e| BuildError::Internal(format!("{}: {e}", dst.display())))?;
            } else {
                return Err(BuildError::Source(format!("{}: links and special files are not allowed in the app's files", e.file_name().to_string_lossy())));
            }
        }
        Ok(())
    }
    copy(files, tree)
}

/// Bytes of the `.py` files under `dir` (a Python app's code, for the shared runtime's size limit).
pub fn py_code_bytes(dir: &Path) -> u64 {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => n += py_code_bytes(&p),
                Ok(t) if t.is_file() && p.extension().is_some_and(|x| x == "py") => n += e.metadata().map(|m| m.len()).unwrap_or(0),
                _ => {}
            }
        }
    }
    n
}
