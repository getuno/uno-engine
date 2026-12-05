// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Spark preview builder (docs/PREVIEW_BUILDER.md).
//!
//! A participant sends source — one JS, Python or WebAssembly file, or a `.tar.gz` of a folder — and
//! gets back a deployable, signed Spark, or a refusal that says what is wrong with *their* code.
//! [`Builder::build`] is the whole path:
//!
//! 1. **unpack** ([`unpack`]): one file as is, or a gzip'd tar under limits — size of the upload,
//!    bytes after decompression (a gzip bomb stops at the limit, it is never inflated in full),
//!    number of files, depth; no `..`, no absolute paths, no links, no devices.
//! 2. **language step** (JS: `tools/js/build.mjs`, Python: `tools/py/build.py`; a `.wasm` skips it)
//!    in a subprocess ([`sandbox`]): its own process group, a wall-clock timeout, CPU, data and
//!    file-size rlimits, a watchdog on the resident memory of the whole group, no network (a fresh
//!    network namespace), a scratch directory as `TMPDIR` and `HOME`.
//! 3. **deploy check, compile, sign** — `spark_signer::BuildSigner::sign_build`, the signer's only
//!    signing path: `spark_deploy::check_wasm`, then the pinned Wasmtime (in a subprocess under the
//!    builder's compile limits, [`compile`]), then a manifest of exactly what came out and the
//!    signature. Nothing is signed if any step refuses.
//! 4. [`Built`]: what `spark_gw::Gateway::deploy_signed(spark, &built.envelope, &built.cwasm,
//!    built.bundle)` takes, plus the sizes and the time of every step.
//!
//! **Shared runtimes** ([`BuilderConfig::shared_runtime`], docs/SHARED_RUNTIME.md): a JS or Python
//! app whose code is at most [`BuilderConfig::shared_max_app_bytes`] is not a component of its own.
//! Its language step only bundles (JS: esbuild; Python: bytecode) into `_spark/` of its file tree,
//! the runtime's loader is run once on this host with it (top-level errors are the participant's
//! build errors, as with the per-app snapshot), and [`spark_signer::BuildSigner::sign_app`] signs a
//! manifest naming the language's shared runtime ([`shared`]) and the app's bundle. A larger app
//! gets its own engine as before ([`Built::own_engine`]).
//!
//! At most [`BuilderConfig::max_parallel`] builds run at once; the rest wait in a queue for at most
//! [`Limits::queue_wait`] and are then told the builder is busy.

pub mod compile;
pub mod keys;
pub mod lang;
pub mod sandbox;
pub mod shared;
pub mod unpack;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub use spark_core::vfs::Bundle;
pub use spark_deploy::Checked;
pub use spark_manifest::{ENVELOPE_LEN, Manifest};
pub use spark_signer::BuildSigner;

/// What the participant sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// JavaScript (Workers style, `export default { fetch }`): componentize-js / StarlingMonkey.
    Js,
    /// Python (`def fetch(request, env)`): componentize-py / CPython 3.14.
    Python,
    /// A ready WebAssembly binary: a core module (ABI `spark` v1 + WASI p1: Rust, C, Go) or a
    /// component (WASI 0.2 + `uno:spark`).
    Wasm,
}

impl SourceKind {
    pub fn parse(s: &str) -> Option<SourceKind> {
        match s.to_ascii_lowercase().as_str() {
            "js" | "javascript" => Some(SourceKind::Js),
            "py" | "python" => Some(SourceKind::Python),
            "wasm" | "rust" | "component" => Some(SourceKind::Wasm),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::Js => "js",
            SourceKind::Python => "python",
            SourceKind::Wasm => "wasm",
        }
    }

    /// The name a single uploaded file gets when the request does not give one.
    pub fn default_file(self) -> &'static str {
        match self {
            SourceKind::Js => "app.js",
            SourceKind::Python => "app.py",
            SourceKind::Wasm => "app.wasm",
        }
    }
}

/// One build.
#[derive(Clone, Debug)]
pub struct BuildRequest {
    /// Account and app name: they go into the signed manifest, and `deploy_signed` refuses the
    /// envelope for any other account or name (docs/ARTIFACT_SIGNING.md §1).
    pub account: u64,
    pub name: String,
    /// Deploy sequence of the app, strictly increasing per app (the gateway refuses a lower one:
    /// rollback protection, docs/ARTIFACT_SIGNING.md §5). The caller owns it.
    pub seq: u64,
    pub kind: SourceKind,
    /// One source file, or a gzip'd tar of a folder (told apart by the gzip magic).
    pub source: Vec<u8>,
    /// Name of the single file (`bot.js`, `main.py`): error messages point at it. `None`:
    /// [`SourceKind::default_file`]. Ignored for an archive.
    pub file_name: Option<String>,
    /// Entry file inside an archive (`src/index.js`). `None`: the first that exists of
    /// `index.js app.js main.js worker.js index.mjs src/index.js` (JS), `main.py app.py` (Python),
    /// the only `*.wasm` at the top (Wasm). A `files/` folder at the top of an archive becomes the
    /// version's read-only file tree (WASI `/`).
    pub entry: Option<String>,
}

/// Every limit of a build. [`Limits::default`] is the preview's.
#[derive(Clone, Debug)]
pub struct Limits {
    /// The upload as sent (compressed, for an archive).
    pub max_source_bytes: u64,
    /// All files of an archive after decompression, and the decompressed stream itself.
    pub max_unpacked_bytes: u64,
    /// Entries of an archive (files and folders).
    pub max_files: u32,
    /// Path components of an archive entry.
    pub max_depth: u32,
    /// Language step (JS/Python toolchain): wall clock.
    pub lang_wall: Duration,
    /// Language step: CPU seconds of each process (all its threads), `RLIMIT_CPU`.
    pub lang_cpu_secs: u64,
    /// Language step: private writable memory of each process, `RLIMIT_DATA` — a backstop against
    /// a runaway allocation between two looks of the watchdog, not the memory limit itself
    /// ([`Limits::lang_rss_bytes`] is). `RLIMIT_AS` is not usable: V8 reserves address space in the
    /// gigabytes; Node 26 does not start under `RLIMIT_DATA` = 2 GiB either (its code range).
    pub lang_data_bytes: u64,
    /// Language step: resident memory of the whole process group, watched every 100 ms.
    pub lang_rss_bytes: u64,
    /// Any file a build process writes (`RLIMIT_FSIZE`), language and compile steps.
    pub max_file_bytes: u64,
    /// The WebAssembly binary that goes to the deploy check (uploaded or built).
    pub max_wasm_bytes: u64,
    /// Compile step (the pinned Wasmtime): wall clock.
    pub compile_wall: Duration,
    /// Compile step: CPU seconds (all compiler threads together).
    pub compile_cpu_secs: u64,
    /// Compile step: `RLIMIT_DATA` of the compiler.
    pub compile_data_bytes: u64,
    /// Compile step: the compiled artifact (`.cwasm`).
    pub max_cwasm_bytes: u64,
    /// Longest wait for a free build slot before [`BuildError::Busy`].
    pub queue_wait: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_source_bytes: 10 << 20,
            max_unpacked_bytes: 50 << 20,
            max_files: 2000,
            max_depth: 16,
            lang_wall: Duration::from_secs(120),
            lang_cpu_secs: 240,
            lang_data_bytes: 8 << 30,
            lang_rss_bytes: 3 << 30,
            max_file_bytes: 256 << 20,
            max_wasm_bytes: 64 << 20,
            compile_wall: Duration::from_secs(90),
            compile_cpu_secs: 180,
            compile_data_bytes: 2 << 30,
            max_cwasm_bytes: 160 << 20,
            queue_wait: Duration::from_secs(120),
        }
    }
}

/// Where the toolchains are and how the builder runs. [`BuilderConfig::from_env`] reads the same
/// variables as `scripts/host.sh`.
#[derive(Clone, Debug)]
pub struct BuilderConfig {
    /// A checkout of this repository: `tools/js` (with `node_modules`), `tools/py`, `sdk/`, `wit/`.
    /// `SPARK_TOOLS_ROOT`; default: the tree this crate was built from.
    pub tools_root: PathBuf,
    /// `node` (componentize-js spawns `node` itself: its directory goes first in `PATH`). `SPARK_NODE`, default `node`.
    pub node: PathBuf,
    /// CPython 3.14 (`tools/py/build.py` needs 3.14 bytecode). `SPARK_PY314`.
    pub python314: PathBuf,
    /// The componentize-py virtualenv. `SPARK_PY_COMP`.
    pub py_comp: PathBuf,
    /// Wasmtime CLI 49.0.2, the pinned compiler. `SPARK_WASMTIME_CLI`.
    pub wasmtime_cli: PathBuf,
    /// Target of the cells: `None` — this host (the preview's in-process cells; the manifest says
    /// `spark_manifest::OWN_TARGET`), or `x86_64-unknown-none` for seL4 cells.
    pub target: Option<String>,
    /// Scratch space: one directory per build, removed afterwards. `SPARK_BUILD_DIR`, default
    /// `$TMPDIR/spark-builder`.
    pub work_dir: PathBuf,
    /// Builder epoch written into every manifest (docs/ARTIFACT_SIGNING.md §5). `SPARK_BUILD_EPOCH`.
    pub epoch: u32,
    /// Builds at once; the rest queue.
    pub max_parallel: usize,
    /// Compiler threads per build (`RAYON_NUM_THREADS`), so two builds leave cores to the gateway.
    pub compile_threads: usize,
    /// Run build subprocesses in a fresh network namespace (no network at all). If the kernel does
    /// not allow it (unprivileged user namespaces off), [`Builder::new`] fails rather than build
    /// with network; set `false` (`SPARK_BUILD_NETWORK=allow`) to accept that knowingly.
    pub deny_network: bool,
    /// Files and folders the build subprocesses must not read although they run as the builder's
    /// uid — the signing key above all: covered in the subprocess's own mount namespace (a file by
    /// `/dev/null`, a folder by an empty tmpfs). `SPARK_BUILD_HIDE` (`:`-separated) plus
    /// `SPARK_BUILD_KEY` if set. [`Builder::new`] refuses a path that does not exist.
    pub hide_paths: Vec<PathBuf>,
    /// JS and Python apps on the language's shared runtime (docs/SHARED_RUNTIME.md) instead of an
    /// engine of their own. `SPARK_SHARED_RUNTIME=1`; spark-serve turns it on for a cell system.
    pub shared_runtime: bool,
    /// Largest app code on a shared runtime (JS: the esbuild bundle; Python: its `.py` files): the
    /// runtime loads it before every request, in the cell. Larger apps get their own engine.
    /// `SPARK_SHARED_MAX_APP_KB`, default 256.
    pub shared_max_app_bytes: u64,
    /// With cells on another target: also keep each shared runtime compiled and checked for this
    /// host, so an app can be signed for in-process cells without a build ([`Builder::sign_host`];
    /// spark-serve's spare cells, docs/FAILOVER.md). `SPARK_BUILD_HOST_TWIN=1`.
    pub host_twin: bool,
    pub limits: Limits,
}

impl BuilderConfig {
    pub fn from_env() -> BuilderConfig {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let tools_root = var("SPARK_TOOLS_ROOT").unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
        let tools_root = tools_root.canonicalize().unwrap_or(tools_root);
        BuilderConfig {
            node: var("SPARK_NODE").unwrap_or_else(|| "node".into()),
            python314: var("SPARK_PY314").unwrap_or_else(|| "python3.14".into()),
            py_comp: var("SPARK_PY_COMP").unwrap_or_else(|| tools_root.join("vendor/py-comp")),
            wasmtime_cli: var("SPARK_WASMTIME_CLI").unwrap_or_else(|| "wasmtime".into()),
            target: std::env::var("SPARK_BUILD_TARGET").ok().filter(|t| !t.is_empty() && t != "host"),
            work_dir: var("SPARK_BUILD_DIR").unwrap_or_else(|| std::env::temp_dir().join("spark-builder")),
            epoch: std::env::var("SPARK_BUILD_EPOCH").ok().and_then(|e| e.parse().ok()).unwrap_or(0),
            max_parallel: 2,
            compile_threads: 4,
            deny_network: std::env::var("SPARK_BUILD_NETWORK").map_or(true, |v| v != "allow"),
            hide_paths: std::env::var_os("SPARK_BUILD_HIDE")
                .map(|v| std::env::split_paths(&v).filter(|p| !p.as_os_str().is_empty()).collect::<Vec<PathBuf>>())
                .unwrap_or_default()
                .into_iter()
                .chain(var("SPARK_BUILD_KEY"))
                .collect(),
            shared_runtime: std::env::var("SPARK_SHARED_RUNTIME").is_ok_and(|v| v == "1"),
            shared_max_app_bytes: std::env::var("SPARK_SHARED_MAX_APP_KB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(256) << 10,
            host_twin: std::env::var("SPARK_BUILD_HOST_TWIN").is_ok_and(|v| v == "1"),
            limits: Limits::default(),
            tools_root,
        }
    }
}

/// `12 MiB`, `256 KiB`, `100 B`.
pub fn size(b: u64) -> String {
    match b {
        b if b >= 1 << 20 && b % (1 << 20) == 0 => format!("{} MiB", b >> 20),
        b if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / (1 << 20) as f64),
        b if b >= 1 << 10 => format!("{} KiB", b >> 10),
        b => format!("{b} B"),
    }
}

/// How long one step took.
#[derive(Clone, Debug)]
pub struct Step {
    /// `queue`, `unpack`, `js`/`python`, `bundle`, `check+compile+sign`.
    pub name: &'static str,
    pub wall: Duration,
    /// CPU of the step's subprocesses (user + system), where it is known.
    pub cpu: Option<Duration>,
}

/// Sizes and times of a build: for the participant's deploy log and for the operator.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub source_bytes: u64,
    /// Files and bytes after unpacking (1 and the size, for a single file).
    pub files: u32,
    pub unpacked_bytes: u64,
    pub wasm_bytes: u64,
    pub cwasm_bytes: u64,
    pub bundle_files: u32,
    pub bundle_bytes: u64,
    pub steps: Vec<Step>,
    pub total: Duration,
    /// What the toolchain printed on success (warnings), cleaned of the builder's paths.
    pub warnings: String,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "source {} B ({} files, {} B unpacked) -> wasm {} B -> cwasm {} B", self.source_bytes, self.files, self.unpacked_bytes, self.wasm_bytes, self.cwasm_bytes)?;
        if self.bundle_files > 0 {
            write!(f, ", files {} ({} B)", self.bundle_files, self.bundle_bytes)?;
        }
        write!(f, "; total {} ms:", self.total.as_millis())?;
        for s in &self.steps {
            write!(f, " {} {} ms", s.name, s.wall.as_millis())?;
            if let Some(c) = s.cpu {
                write!(f, " (cpu {} ms)", c.as_millis())?;
            }
            write!(f, ";")?;
        }
        Ok(())
    }
}

/// A signed build: everything `Gateway::deploy_signed` takes.
///
/// ```ignore
/// let built = builder.build(req)?;
/// gateway.deploy_signed(spark /* account = built.account, name = built.name */, &built.envelope, &built.cwasm, built.bundle)?;
/// ```
pub struct Built {
    pub account: u64,
    pub name: String,
    pub seq: u64,
    /// The signed manifest (docs/ARTIFACT_SIGNING.md §1): key id | ed25519 signature | manifest.
    pub envelope: [u8; ENVELOPE_LEN],
    /// The compiled artifact the manifest names.
    pub cwasm: Vec<u8>,
    /// The version's read-only file tree (empty if none); the manifest names its `to_blob` bytes.
    pub bundle: Bundle,
    pub manifest: Manifest,
    /// What the deploy check found (core module or component, start-up work).
    pub checked: Checked,
    /// On a shared runtime: its hash (the code is the runtime's, the same for every app of the
    /// language; the app's own code is in `bundle`).
    pub runtime: Option<[u8; 32]>,
    /// Shared runtimes were on but the app is too large for one: it has an engine of its own.
    pub own_engine: bool,
    pub report: Report,
}

/// Why there is no build. [`BuildError::public_message`] is what the participant sees.
#[derive(Debug)]
pub enum BuildError {
    /// Every build slot was taken for [`Limits::queue_wait`].
    Busy { waited: Duration },
    /// The upload itself: too large, not a gzip'd tar, `..` or a link in it, no entry file.
    Source(String),
    /// The participant's code does not build: a syntax error, an exception while the module is
    /// loaded, a missing import. The toolchain's own words, without the builder's paths.
    Code(String),
    /// The binary was built (or uploaded) but the deploy check or the compiler refuses it.
    Refused(String),
    /// A step went past a limit: which one and the figure.
    Limit(String),
    /// Only from [`Builder::build_quick`]: the code needs more than a quick build gives — its
    /// compile ran past the quick wall-clock limit, or it is too large for the shared runtime.
    /// The caller says where such code goes instead (a regular deploy).
    Heavy(String),
    /// Ours: a toolchain missing, no disk. Logged; the participant gets a generic line.
    Internal(String),
}

impl BuildError {
    /// The text for the participant: their problem in their terms, or a generic line for ours.
    pub fn public_message(&self) -> String {
        match self {
            BuildError::Busy { waited } => format!("the builder is busy (waited {} s for a free slot); try again in a minute", waited.as_secs()),
            BuildError::Source(m) => format!("cannot use the upload: {m}"),
            BuildError::Code(m) => format!("your code does not build:\n{m}"),
            BuildError::Refused(m) => format!("cannot deploy this binary: {m}"),
            BuildError::Limit(m) => format!("the build was stopped: {m}"),
            BuildError::Heavy(m) => format!("too heavy for a quick build: {m}"),
            BuildError::Internal(_) => "the build failed on our side; it has been logged, please try again later".to_string(),
        }
    }

    /// Whether the participant can fix it (everything but `Busy` and `Internal`).
    pub fn is_participants(&self) -> bool {
        !matches!(self, BuildError::Busy { .. } | BuildError::Internal(_))
    }
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::Internal(m) => write!(f, "internal: {m}"),
            other => f.write_str(&other.public_message()),
        }
    }
}

impl std::error::Error for BuildError {}

/// Counting gate: at most `max` holders, waiters time out.
struct Gate {
    busy: Mutex<usize>,
    freed: Condvar,
    max: usize,
}

struct Slot<'a>(&'a Gate);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.0.freed.notify_one();
    }
}

impl Gate {
    fn enter(&self, wait: Duration) -> Option<Slot<'_>> {
        let deadline = Instant::now() + wait;
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        while *busy >= self.max {
            let left = deadline.checked_duration_since(Instant::now())?;
            busy = self.freed.wait_timeout(busy, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        *busy += 1;
        Some(Slot(self))
    }
}

/// The build service of one node. `Send + Sync`: share it (`Arc<Builder>`) between request
/// handlers; [`Builder::build`] blocks for the length of a build (seconds), so call it from a
/// worker thread.
pub struct Builder {
    cfg: BuilderConfig,
    signer: BuildSigner,
    compiler: spark_deploy::Compiler,
    gate: Gate,
    jobs: AtomicU64,
    runtimes: Option<shared::Runtimes>,
    /// The compiler under a shorter wall-clock limit, per limit (s): [`Builder::build_quick`].
    quick: Mutex<std::collections::HashMap<u64, spark_deploy::Compiler>>,
}

impl Builder {
    /// Checks the toolchains are where `cfg` says, writes the compiler's limit wrapper into
    /// `cfg.work_dir`, and (with `deny_network`) that a subprocess can be cut off the network.
    pub fn new(cfg: BuilderConfig, signer: BuildSigner) -> Result<Builder, String> {
        std::fs::create_dir_all(&cfg.work_dir).map_err(|e| format!("{}: {e}", cfg.work_dir.display()))?;
        let missing: Vec<String> = ["tools/js/build.mjs", "tools/js/node_modules/@bytecodealliance/componentize-js/package.json", "tools/py/build.py", "sdk/js/spark.js", "sdk/python/spark/__init__.py", "wit"]
            .iter()
            .map(|p| cfg.tools_root.join(p))
            .chain([cfg.py_comp.join("bin/componentize-py")])
            .filter(|p| !p.exists())
            .map(|p| p.display().to_string())
            .collect();
        if !missing.is_empty() {
            return Err(format!("toolchain incomplete (docs/PREVIEW_BUILDER.md, installation): missing {}", missing.join(", ")));
        }
        let compiler = compile::limited_compiler(&cfg)?;
        if cfg.deny_network || !cfg.hide_paths.is_empty() {
            sandbox::probe_network_isolation()?;
        }
        for p in &cfg.hide_paths {
            sandbox::Hidden::new(p).map_err(|e| format!("hide {}: {e}", p.display()))?;
        }
        let gate = Gate { busy: Mutex::new(0), freed: Condvar::new(), max: cfg.max_parallel.max(1) };
        let runtimes = if cfg.shared_runtime { Some(shared::Runtimes::new()?) } else { None };
        Ok(Builder { cfg, signer, compiler, gate, jobs: AtomicU64::new(0), runtimes, quick: Mutex::new(Default::default()) })
    }

    pub fn config(&self) -> &BuilderConfig {
        &self.cfg
    }

    /// Whether the signing key is a TEST key (a production gateway does not trust it).
    pub fn test_key(&self) -> bool {
        self.signer.is_test()
    }

    /// Public key of the signer: the line for the gateway's `trusted.keys`.
    pub fn public_key(&self) -> [u8; 32] {
        self.signer.public()
    }

    /// Build the shared runtimes now (a minute each the first time; then from the cache under
    /// `work_dir`) instead of at the first app of the language. Blocks.
    pub fn warm_runtimes(&self) -> Result<Vec<(SourceKind, [u8; 32], usize)>, String> {
        let Some(rts) = &self.runtimes else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        for kind in [SourceKind::Js, SourceKind::Python] {
            let r = rts.get(&self.cfg, &self.signer, &self.compiler, kind).map_err(|e| e.to_string())?;
            out.push((kind, r.cell.hash(), r.cell.code().len()));
        }
        Ok(out)
    }

    /// An app already built on a shared runtime, signed again for in-process cells on this host:
    /// the runtime's host twin ([`BuilderConfig::host_twin`]) and the same `bundle` (the app's own
    /// code and files, which do not depend on the target). No build: the runtime is ready after
    /// the first one, then this takes a signature. The code is the twin's (`Arc`: one copy).
    pub fn sign_host(&self, account: u64, app: &str, seq: u64, kind: SourceKind, bundle: &[u8]) -> Result<([u8; ENVELOPE_LEN], Arc<shared::LangRuntime>), BuildError> {
        let Some(rts) = &self.runtimes else { return Err(BuildError::Internal("no shared runtimes".into())) };
        let rt = rts.get(&self.cfg, &self.signer, &self.compiler, kind)?;
        // Cells on this host already: the runtime itself is the host's.
        let twin = match (&rt.twin, &self.cfg.target) {
            (Some(t), _) => t,
            (None, None) => &rt.cell,
            (None, Some(_)) => return Err(BuildError::Internal("no host twin of the shared runtime (SPARK_BUILD_HOST_TWIN)".into())),
        };
        let sreq = spark_signer::BuildRequest { account, app, seq, bundle: Some(bundle), epoch: self.cfg.epoch };
        let signed = self.signer.sign_app(twin, &sreq).map_err(|e| BuildError::Internal(format!("host twin: {e}")))?;
        Ok((signed.envelope, rt))
    }

    /// The whole path from source to a signed build. Blocks; at most `max_parallel` at once.
    pub fn build(&self, req: BuildRequest) -> Result<Built, BuildError> {
        self.build_with(req, None, false)
    }

    /// [`Builder::build`] for this host instead of the cells' target ([`BuilderConfig::target`]),
    /// and always with an engine of its own: the host copy of an app for spark-serve's spare cells
    /// (docs/FAILOVER.md) — a wasm app, or JS/Python too large for the shared runtime, whose
    /// stored artifact runs on the cells' CPU only. The same path, checks and limits as a deploy:
    /// unpack, the language step in the jail, the deploy check, the pinned compiler under the
    /// compile limits, the signature (the manifest says `spark_manifest::OWN_TARGET`). Blocks,
    /// takes a build slot like any build: the caller runs it in the background.
    pub fn build_host(&self, req: BuildRequest) -> Result<Built, BuildError> {
        self.build_with(req, None, true)
    }

    /// [`Builder::build`] for code run at once (spark-serve's `POST /v1/run`): the compile step
    /// stops after `compile_wall` (at most [`Limits::compile_wall`]), and JS or Python too large
    /// for the shared runtime is not built with an engine of its own. Both are
    /// [`BuildError::Heavy`]; the builder is not held longer than that.
    pub fn build_quick(&self, req: BuildRequest, compile_wall: Duration) -> Result<Built, BuildError> {
        self.build_with(req, Some(compile_wall.min(self.cfg.limits.compile_wall).max(Duration::from_secs(1))), false)
    }

    fn quick_compiler(&self, wall: Duration) -> Result<spark_deploy::Compiler, BuildError> {
        let mut q = self.quick.lock().unwrap();
        if let Some(c) = q.get(&wall.as_secs()) {
            return Ok(c.clone());
        }
        let c = compile::limited_compiler_at(&self.cfg, wall, &format!("wasmtime-limited-{}s", wall.as_secs())).map_err(BuildError::Internal)?;
        q.insert(wall.as_secs(), c.clone());
        Ok(c)
    }

    fn build_with(&self, req: BuildRequest, quick: Option<Duration>, host: bool) -> Result<Built, BuildError> {
        let start = Instant::now();
        let slot = self.gate.enter(self.cfg.limits.queue_wait).ok_or(BuildError::Busy { waited: self.cfg.limits.queue_wait })?;
        let mut report = Report::default();
        report.steps.push(Step { name: "queue", wall: start.elapsed(), cpu: None });
        let job = self.cfg.work_dir.join(format!("job-{}-{}", std::process::id(), self.jobs.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&job);
        std::fs::create_dir_all(&job).map_err(|e| BuildError::Internal(format!("{}: {e}", job.display())))?;
        let r = self.build_in(&job, req, &mut report, quick, host);
        let _ = std::fs::remove_dir_all(&job);
        drop(slot);
        let mut built = r?;
        report.total = start.elapsed();
        built.report = report;
        Ok(built)
    }

    /// `host`: compiled for this host with an engine of its own ([`Builder::build_host`]).
    fn build_in(&self, job: &Path, req: BuildRequest, report: &mut Report, quick: Option<Duration>, host: bool) -> Result<Built, BuildError> {
        let l = &self.cfg.limits;
        // 1. unpack
        let t = Instant::now();
        report.source_bytes = req.source.len() as u64;
        let src = job.join("src");
        let tree = unpack::unpack(&req.source, req.kind, req.file_name.as_deref(), &src, l)?;
        report.files = tree.files;
        report.unpacked_bytes = tree.bytes;
        let entry = unpack::find_entry(&src, &tree, req.kind, req.entry.as_deref())?;
        report.steps.push(Step { name: "unpack", wall: t.elapsed(), cpu: None });

        let files_dir = src.join("files");
        let files_dir = files_dir.is_dir().then_some(files_dir);
        let mut own_engine = false;
        if let (Some(rts), SourceKind::Js | SourceKind::Python, false) = (&self.runtimes, req.kind, host) {
            match self.build_shared(rts, job, &req, &src, &entry, files_dir.as_deref(), report)? {
                Some(b) => return Ok(b),
                None if quick.is_some() => {
                    return Err(BuildError::Heavy(format!("the code is larger than {} after bundling, the most the shared engine takes", size(self.cfg.shared_max_app_bytes))));
                }
                None => own_engine = true,
            }
        }

        // 2. language step
        let out = job.join("out");
        std::fs::create_dir_all(&out).map_err(|e| BuildError::Internal(format!("{}: {e}", out.display())))?;
        let (wasm, bundle_dir) = match req.kind {
            SourceKind::Wasm => {
                let wasm = std::fs::read(&entry).map_err(|e| BuildError::Internal(format!("{}: {e}", entry.display())))?;
                (wasm, files_dir)
            }
            SourceKind::Js | SourceKind::Python => {
                let t = Instant::now();
                let ran = lang::run(&self.cfg, job, &src, &entry, req.kind, files_dir.as_deref(), &out)?;
                report.steps.push(Step { name: req.kind.as_str(), wall: t.elapsed(), cpu: Some(ran.cpu) });
                report.warnings = ran.warnings;
                let wasm = std::fs::read(&ran.wasm).map_err(|e| BuildError::Internal(format!("{}: {e}", ran.wasm.display())))?;
                (wasm, ran.bundle.or(files_dir))
            }
        };
        report.wasm_bytes = wasm.len() as u64;
        if report.wasm_bytes > l.max_wasm_bytes {
            return Err(BuildError::Limit(format!("the WebAssembly binary is {} MiB, the limit is {} MiB", report.wasm_bytes >> 20, l.max_wasm_bytes >> 20)));
        }

        // The version's file tree: its bytes go into the manifest, so it is fixed before signing.
        let t = Instant::now();
        let bundle = match &bundle_dir {
            Some(d) => unpack::bundle_from_dir(d)?,
            None => Bundle::empty(),
        };
        let blob = (bundle.entries() > 1).then(|| bundle.to_blob());
        report.bundle_files = bundle.entries().saturating_sub(1) as u32;
        report.bundle_bytes = bundle.bytes();
        if bundle_dir.is_some() {
            report.steps.push(Step { name: "bundle", wall: t.elapsed(), cpu: None });
        }

        // 3. deploy check + pinned compiler under limits + signature: the signer's one path.
        let t = Instant::now();
        let sreq = spark_signer::BuildRequest { account: req.account, app: &req.name, seq: req.seq, bundle: blob.as_deref(), epoch: self.cfg.epoch };
        let scratch = job.join("compile");
        let mut compiler = match quick {
            Some(w) => self.quick_compiler(w)?,
            None => self.compiler.clone(),
        };
        if host {
            // The same limited compiler (the wrapper is the same), for this host.
            compiler.target = None;
        }
        let signed = self.signer.sign_build(&compiler, &wasm, &sreq, &scratch).map_err(|e| compile::explain(e, &self.cfg, job, quick))?;
        report.steps.push(Step { name: "check+compile+sign", wall: t.elapsed(), cpu: None });
        report.cwasm_bytes = signed.cwasm.len() as u64;
        Ok(Built {
            account: req.account,
            name: req.name,
            seq: req.seq,
            envelope: signed.envelope,
            cwasm: signed.cwasm,
            bundle,
            manifest: signed.manifest,
            checked: signed.checked,
            runtime: None,
            own_engine,
            report: Report::default(),
        })
    }

    /// A JS or Python app on its language's shared runtime; `None` if its code is too large for
    /// one (it then gets an engine of its own).
    #[allow(clippy::too_many_arguments)]
    fn build_shared(&self, rts: &shared::Runtimes, job: &Path, req: &BuildRequest, src: &Path, entry: &Path, files: Option<&Path>, report: &mut Report) -> Result<Option<Built>, BuildError> {
        let max = self.cfg.shared_max_app_bytes;
        let tree = job.join("bundle");
        let t = Instant::now();
        let (cpu, code_bytes) = match req.kind {
            SourceKind::Js => {
                let (app_js, cpu, warnings) = shared::js_bundle(&self.cfg, job, src, entry, &tree)?;
                report.warnings = warnings;
                let n = std::fs::metadata(&app_js).map(|m| m.len()).unwrap_or(0);
                if let Some(f) = files {
                    shared::copy_files(f, &tree)?;
                }
                (cpu, n)
            }
            _ => {
                let cpu = shared::py_bundle(&self.cfg, job, src, entry, files, &tree)?;
                (cpu, shared::py_code_bytes(&tree.join(shared::RESERVED_DIR)))
            }
        };
        report.steps.push(Step { name: if req.kind == SourceKind::Js { "js-bundle" } else { "python-bundle" }, wall: t.elapsed(), cpu: Some(cpu) });
        report.wasm_bytes = code_bytes;
        if code_bytes > max {
            eprintln!("[spark-builder] {} (account {}): app code {} is over the shared runtime's {}: own engine", req.name, req.account, size(code_bytes), size(max));
            let _ = std::fs::remove_dir_all(&tree);
            return Ok(None);
        }
        let t = Instant::now();
        let bundle = unpack::bundle_from_dir(&tree)?;
        let blob = bundle.to_blob();
        report.bundle_files = bundle.entries().saturating_sub(1) as u32;
        report.bundle_bytes = bundle.bytes();
        report.steps.push(Step { name: "bundle", wall: t.elapsed(), cpu: None });

        let t = Instant::now();
        let rt = rts.get(&self.cfg, &self.signer, &self.compiler, req.kind)?;
        if t.elapsed() > Duration::from_millis(50) {
            report.steps.push(Step { name: "runtime", wall: t.elapsed(), cpu: None });
        }
        let t = Instant::now();
        let probe = Bundle::from_blob_copied(&blob).map_err(|e| BuildError::Internal(format!("bundle: {e}")))?;
        rts.probe(&rt, probe, self.cfg.limits.lang_data_bytes.min(512 << 20))?;
        report.steps.push(Step { name: "load-check", wall: t.elapsed(), cpu: None });

        let t = Instant::now();
        let sreq = spark_signer::BuildRequest { account: req.account, app: &req.name, seq: req.seq, bundle: Some(&blob), epoch: self.cfg.epoch };
        let signed = self.signer.sign_app(&rt.cell, &sreq).map_err(|e| compile::explain(e, &self.cfg, job, None))?;
        report.steps.push(Step { name: "sign", wall: t.elapsed(), cpu: None });
        report.cwasm_bytes = rt.cell.code().len() as u64;
        Ok(Some(Built {
            account: req.account,
            name: req.name.clone(),
            seq: req.seq,
            envelope: signed.envelope,
            cwasm: rt.cell.code().to_vec(),
            bundle,
            manifest: signed.manifest,
            checked: rt.cell.checked().clone(),
            runtime: Some(rt.cell.hash()),
            own_engine: false,
            report: Report::default(),
        }))
    }
}
