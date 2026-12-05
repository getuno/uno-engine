// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! From a customer's source to what the gateway loads: a signed manifest, the artifact and the
//! version's file tree (docs/ARTIFACT_SIGNING.md §2).
//!
//! The preview builder (JS/Python/wasm → check → compile with limits → sign with the preview key)
//! is `crates/spark-builder`; it plugs in here behind [`Builder`]. Until it is merged this file
//! has: [`WasmCliBuilder`] — wasm only, the existing deploy path (`spark_deploy` check + the
//! pinned `wasmtime compile`, `spark_signer::BuildSigner`); [`NoBuilder`]; and, with the
//! `dev-builder` feature or in tests, [`DevBuilder`] — a `.wasm`/`.wat` compiled in-process and
//! signed with the suites' TEST key.

use crate::store::Lang;
use std::path::PathBuf;
use std::sync::Arc;

/// Code for the spare cells ([`Builder::sign_host`]): shared, not copied per app.
pub type HostCode = Arc<dyn AsRef<[u8]> + Send + Sync>;

pub struct BuildRequest<'a> {
    pub account: u64,
    pub app: &'a str,
    /// Deploy sequence the manifest must carry (above every earlier one of this app).
    pub seq: u64,
    pub lang: Lang,
    /// One source file, or a gzip'd tar of a folder (starts with `1f 8b`).
    pub source: &'a [u8],
    /// Entry file inside an archive (`?entry=`); `None`: the builder's default.
    pub entry: Option<&'a str>,
}

pub struct Built {
    /// The signed manifest envelope (`spark_manifest::ENVELOPE_LEN` bytes).
    pub envelope: Vec<u8>,
    pub cwasm: Vec<u8>,
    /// The version's file tree as `Bundle::to_blob` bytes, if it has one (Python: stdlib + app).
    pub bundle: Option<Vec<u8>>,
    /// The code is a shared language runtime (docs/SHARED_RUNTIME.md): the same bytes for every
    /// app of the language, stored once.
    pub shared_code: bool,
    /// Shared runtimes are on, but the app is too large for one: it has an engine of its own
    /// (their number is capped, `SPARK_OWN_ENGINE_MAX`).
    pub own_engine: bool,
}

/// Why nothing was built. `User`: the customer's code (shown to them as is: compiler output,
/// the deploy check's reason). `Internal`: ours (logged; the customer sees a short text).
#[derive(Debug)]
pub enum BuildError {
    User(String),
    Unsupported(String),
    /// Every build slot of the builder stayed taken: try again later.
    Busy(String),
    /// Only from [`Builder::build_quick`]: the code needs more than a quick build gives (its
    /// compile ran past the limit, or it needs an engine of its own); a regular deploy builds it.
    Heavy(String),
    Internal(String),
}

pub trait Builder: Send + Sync {
    fn build(&self, req: &BuildRequest) -> Result<Built, BuildError>;
    /// A build for code run at once (`POST /v1/run`): the compile step stops after
    /// `compile_max` ([`BuildError::Heavy`]). Builders without a limited compile step (the DEV
    /// builder, the wasm-only CLI builder) build as usual.
    fn build_quick(&self, req: &BuildRequest, _compile_max: std::time::Duration) -> Result<Built, BuildError> {
        self.build(req)
    }
    /// Languages it builds, for the API's answers.
    fn langs(&self) -> Vec<Lang>;
    fn label(&self) -> String;
    /// Id of the key it signs with (hex), to check that a remote cell system trusts it.
    fn key_id(&self) -> Option<String> {
        None
    }
    /// Spare cells (docs/FAILOVER.md): an app already built on a shared runtime (`bundle`: its
    /// stored file tree), signed for the in-process cells of this host — the envelope and the
    /// code. No build. `Err` if this builder keeps no host copy of the runtimes.
    fn sign_host(&self, _account: u64, _app: &str, _seq: u64, _lang: Lang, _bundle: &[u8]) -> Result<(Vec<u8>, HostCode), String> {
        Err("this builder keeps no host copy of the shared runtimes".into())
    }
    /// Spare cells (docs/FAILOVER.md): an app with an engine of its own (wasm, or JS/Python too
    /// large for the shared runtime) built again from its stored source for the in-process cells
    /// of this host — the same checks and limits as [`Builder::build`], the manifest for
    /// `spark_manifest::OWN_TARGET`. Blocks for the length of a build: the core runs it in the
    /// background and keeps the result on disk (`Store::write_spare`).
    fn build_host(&self, _req: &BuildRequest) -> Result<Built, BuildError> {
        Err(BuildError::Unsupported("this builder makes no host copies of apps".into()))
    }
}

pub struct NoBuilder;

impl Builder for NoBuilder {
    fn build(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        Err(BuildError::Unsupported(format!("this server has no builder: {} apps cannot be deployed", req.lang.as_str())))
    }
    fn langs(&self) -> Vec<Lang> {
        Vec::new()
    }
    fn label(&self) -> String {
        "none".into()
    }
}

/// wasm only: the deploy check and the pinned compiler (`SPARK_WASMTIME_CLI`), signed with the
/// preview key. JS and Python need the preview builder (crates/spark-builder).
pub struct WasmCliBuilder {
    pub compiler: spark_deploy::Compiler,
    pub signer: spark_signer::BuildSigner,
    pub scratch: PathBuf,
}

impl WasmCliBuilder {
    fn build_for(&self, req: &BuildRequest, compiler: &spark_deploy::Compiler) -> Result<Built, BuildError> {
        if req.lang != Lang::Wasm {
            return Err(BuildError::Unsupported(format!("{} apps are not built on this server yet (only wasm)", req.lang.as_str())));
        }
        let r = spark_signer::BuildRequest { account: req.account, app: req.app, seq: req.seq, bundle: None, epoch: spark_manifest::baked::MIN_EPOCH };
        let dir = self.scratch.join(format!("{}-{}-{}", req.app, req.seq, compiler.target.as_deref().unwrap_or("host")));
        let res = self.signer.sign_build(compiler, req.source, &r, &dir);
        let _ = std::fs::remove_dir_all(&dir);
        match res {
            Ok(b) => Ok(Built { envelope: b.envelope.to_vec(), cwasm: b.cwasm, bundle: None, shared_code: false, own_engine: false }),
            Err(spark_signer::SignError::Build(spark_deploy::BuildError::Internal(e))) => Err(BuildError::Internal(e)),
            Err(e) => Err(BuildError::User(e.to_string())),
        }
    }
}

impl Builder for WasmCliBuilder {
    fn key_id(&self) -> Option<String> {
        Some(spark_manifest::hex(&self.signer.key_id()))
    }
    fn build(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        self.build_for(req, &self.compiler)
    }
    fn build_host(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        self.build_for(req, &spark_deploy::Compiler { wasmtime_cli: self.compiler.wasmtime_cli.clone(), target: None })
    }
    fn langs(&self) -> Vec<Lang> {
        vec![Lang::Wasm]
    }
    fn label(&self) -> String {
        format!("wasm via {}", self.compiler.wasmtime_cli.display())
    }
}

/// DEV and tests: a `.wasm` or `.wat` source checked by the deploy check, compiled in this process
/// for the in-process cell's engine and signed with the suites' TEST key. Never in a preview build
/// (the feature pulls the compiler into the binary; a preview binary trusts no test key).
#[cfg(any(test, feature = "dev-builder"))]
pub struct DevBuilder {
    signer: spark_signer::TestSigner,
    engine: wasmtime::Engine,
}

#[cfg(any(test, feature = "dev-builder"))]
impl DevBuilder {
    pub fn new(key: &std::path::Path) -> Result<DevBuilder, String> {
        let signer = spark_signer::TestSigner::load(key)?;
        // The engine of `spark_core::host::Runner::new(&CodePlacement::Os)`.
        let mut cfg = spark_core::wt::config(&spark_core::wt::CodePlacement::Os, false);
        cfg.epoch_interruption(true);
        cfg.wasm_component_model(true);
        let engine = wasmtime::Engine::new(&cfg).map_err(|e| e.to_string())?;
        Ok(DevBuilder { signer, engine })
    }

    pub fn public(&self) -> [u8; 32] {
        self.signer.public()
    }
}

#[cfg(any(test, feature = "dev-builder"))]
impl Builder for DevBuilder {
    fn key_id(&self) -> Option<String> {
        Some(spark_manifest::hex(&self.signer.key_id()))
    }
    fn build(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        if req.lang != Lang::Wasm {
            return Err(BuildError::Unsupported(format!("the dev builder builds wasm (binary or text), not {}", req.lang.as_str())));
        }
        let wasm = wat::parse_bytes(req.source).map_err(|e| BuildError::User(format!("not WebAssembly: {e}")))?;
        let checked = spark_deploy::check_wasm(&wasm).map_err(|r| BuildError::User(format!("deploy refused: {r}")))?;
        let component = checked.kind == spark_deploy::Kind::Component;
        let cwasm = if component { self.engine.precompile_component(&wasm) } else { self.engine.precompile_module(&wasm) }.map_err(|e| BuildError::User(format!("does not compile: {e:#}")))?;
        let m = spark_manifest::Manifest::new(
            req.account,
            req.app,
            req.seq,
            component,
            spark_signer::sha256(&cwasm),
            cwasm.len() as u64,
            None,
            spark_manifest::OWN_TARGET,
            spark_manifest::WASMTIME_VERSION,
            0,
            spark_manifest::baked::MIN_EPOCH,
        )
        .ok_or_else(|| BuildError::Internal("the manifest does not fit".into()))?;
        Ok(Built { envelope: self.signer.sign(&m).to_vec(), cwasm, bundle: None, shared_code: false, own_engine: false })
    }
    /// The dev builder compiles for this host anyway: the host copy is the same build.
    fn build_host(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        self.build(req)
    }
    fn langs(&self) -> Vec<Lang> {
        vec![Lang::Wasm]
    }
    fn label(&self) -> String {
        format!("dev (in-process, TEST key {})", spark_manifest::hex(&self.signer.key_id()))
    }
}

/// The signing key the builder holds must be one this binary trusts, or every deploy would be
/// refused after the build: say so at start-up.
pub fn check_key(public: &[u8; 32], allow_test: bool) -> Result<String, String> {
    let keys = spark_manifest::baked::KEYS;
    if keys.is_empty() {
        return Err("this binary trusts no signing key: build it with SPARK_SIGN_PUBKEYS=<trusted.keys of the node> (docs/PREVIEW_RUNBOOK.md)".into());
    }
    if !allow_test && keys.iter().any(|k| k.test) {
        return Err("this binary trusts a TEST signing key: build the preview with SPARK_SIGN_PROD=1 (or set SPARK_ALLOW_TEST_KEYS=1 on a test stand)".into());
    }
    match keys.iter().find(|k| &k.key == public) {
        Some(k) => Ok(format!("signing key {} ({}) is trusted by this binary", spark_manifest::hex(&k.id()), if k.test { "TEST" } else { "preview" })),
        None => Err(format!(
            "the signing key (id {}) is not one this binary trusts ({}): rebuild with this node's trusted.keys",
            spark_manifest::hex(&spark_manifest::key_id(public)),
            keys.iter().map(|k| spark_manifest::hex(&k.id())).collect::<Vec<_>>().join(", ")
        )),
    }
}
