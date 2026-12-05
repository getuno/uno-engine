// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The preview builder (crates/spark-builder: JS, Python, wasm; one file or a .tar.gz of a
//! folder) behind spark-serve's [`Builder`]. Toolchain paths come from the environment
//! (`SPARK_NODE`, `SPARK_PY314`, `SPARK_PY_COMP`, `SPARK_WASMTIME_CLI`, `SPARK_TOOLS_ROOT`,
//! `SPARK_BUILD_DIR`, default `<state>/build`; crates/spark-builder/env-local.sh), the signing key
//! is the preview key.

use crate::builder::{BuildError, BuildRequest, Builder, Built};
use crate::store::Lang;
use crate::config::Config;
use crate::store::Store;
use spark_builder::{BuildError as E, BuilderConfig, SourceKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct PreviewBuilder {
    b: Arc<spark_builder::Builder>,
}

impl PreviewBuilder {
    /// `key`: the signing key file the signer was loaded from. The build steps run as this
    /// service's user; besides the key they must not see the other apps' sources and secrets, the
    /// KV snapshot, the usage files or the access file: all of it is hidden from them.
    pub fn new(signer: spark_signer::BuildSigner, key: &Path, cfg: &Config) -> Result<PreviewBuilder, String> {
        let mut b = BuilderConfig::from_env();
        b.max_parallel = cfg.max_builds.max(1);
        // The cells' target, not necessarily this host's: a remote seL4 system on x86 runs code
        // compiled for `x86_64-unknown-none` with SSE3…SSE4.2 (spark_deploy::cpu_flags).
        b.target = cfg.cell_target.clone();
        // A cell system (docs/SHARED_RUNTIME.md): JS and Python apps on one shared runtime per
        // language — their deploys are small bundles, the engine is stored there once. In-process
        // cells keep an engine per app. `SPARK_SHARED_RUNTIME=0|1` overrides.
        if std::env::var_os("SPARK_SHARED_RUNTIME").is_none() {
            b.shared_runtime = cfg.cell.is_some();
        }
        // Spare cells here while the cell system is away: each runtime also for this host.
        if std::env::var_os("SPARK_BUILD_HOST_TWIN").is_none() {
            b.host_twin = cfg.spare;
        }
        if cfg.spare && !b.shared_runtime {
            return Err("SPARK_CELL_FALLBACK=local needs the shared runtimes (SPARK_SHARED_RUNTIME=1)".into());
        }
        if std::env::var_os("SPARK_BUILD_DIR").is_none() {
            b.work_dir = cfg.state_dir.join("build");
        }
        // Made now, so that they exist to be hidden on the very first start.
        crate::store::Store::open(&cfg.state_dir)?;
        let private = Store::PRIVATE.iter().map(|d| cfg.state_dir.join(d));
        // The KV service token too, when there is one (it may not exist in memory mode).
        let kv_token = (cfg.kv == crate::config::KvMode::Service).then(|| cfg.kv_token_file.clone());
        for p in [key.to_path_buf(), cfg.access_file.clone()].into_iter().chain(kv_token).chain(private) {
            if !b.hide_paths.contains(&p) {
                b.hide_paths.push(p);
            }
        }
        let b = Arc::new(spark_builder::Builder::new(b, signer)?);
        if b.config().shared_runtime {
            // Built (or taken from the cache) now, not by the first participant's deploy.
            let w = b.clone();
            std::thread::spawn(move || match w.warm_runtimes() {
                Ok(rts) => {
                    for (kind, hash, len) in rts {
                        eprintln!("[spark-serve] shared {} runtime {} ({} MB)", kind.as_str(), spark_manifest::hex(&hash), len >> 20);
                    }
                }
                Err(e) => eprintln!("[spark-serve] shared runtimes: {e} (built again at the first deploy)"),
            });
        }
        Ok(PreviewBuilder { b })
    }

    pub fn hidden(&self) -> Vec<PathBuf> {
        self.b.config().hide_paths.clone()
    }

    pub fn public(&self) -> [u8; 32] {
        self.b.public_key()
    }

    /// A build; `quick`: the compile step's wall-clock limit of `POST /v1/run`
    /// (`spark_builder::Builder::build_quick`); `host`: for this host, with an engine of its own
    /// (`spark_builder::Builder::build_host`, the spare cells' copy).
    fn build_with(&self, req: &BuildRequest, quick: Option<std::time::Duration>, host: bool) -> Result<Built, BuildError> {
        let kind = match req.lang {
            Lang::Js => SourceKind::Js,
            Lang::Python => SourceKind::Python,
            Lang::Wasm => SourceKind::Wasm,
        };
        let r = spark_builder::BuildRequest {
            account: req.account,
            name: req.app.to_string(),
            seq: req.seq,
            kind,
            source: req.source.to_vec(),
            file_name: None,
            entry: req.entry.map(str::to_string),
        };
        let res = match (quick, host) {
            (_, true) => self.b.build_host(r),
            (Some(w), false) => self.b.build_quick(r, w),
            (None, false) => self.b.build(r),
        };
        match res {
            Ok(b) => {
                eprintln!("[spark-serve] built {} (account {}){}: {}", b.name, b.account, if host { " for this host (spare cells)" } else { "" }, b.report);
                // The same rule as the gateway's: a tree with files is part of the manifest.
                let bundle = (b.bundle.entries() > 1).then(|| b.bundle.to_blob());
                Ok(Built { envelope: b.envelope.to_vec(), cwasm: b.cwasm, bundle, shared_code: b.runtime.is_some(), own_engine: b.own_engine })
            }
            Err(e @ E::Busy { .. }) => Err(BuildError::Busy(e.public_message())),
            Err(E::Internal(m)) => Err(BuildError::Internal(m)),
            Err(E::Heavy(m)) => Err(BuildError::Heavy(m)),
            Err(e) => Err(BuildError::User(e.public_message())),
        }
    }
}

/// The host twin's code of one runtime (the runtime itself when the cells are on this host),
/// shared by every app of the language.
struct TwinCode(Arc<spark_builder::shared::LangRuntime>);

impl AsRef<[u8]> for TwinCode {
    fn as_ref(&self) -> &[u8] {
        self.0.twin.as_ref().unwrap_or(&self.0.cell).code()
    }
}

impl Builder for PreviewBuilder {
    fn key_id(&self) -> Option<String> {
        Some(spark_manifest::hex(&spark_manifest::key_id(&self.public())))
    }
    fn sign_host(&self, account: u64, app: &str, seq: u64, lang: Lang, bundle: &[u8]) -> Result<(Vec<u8>, crate::builder::HostCode), String> {
        let kind = match lang {
            Lang::Js => SourceKind::Js,
            Lang::Python => SourceKind::Python,
            Lang::Wasm => return Err("a wasm app has no shared runtime".into()),
        };
        match self.b.sign_host(account, app, seq, kind, bundle) {
            Ok((envelope, rt)) => Ok((envelope.to_vec(), Arc::new(TwinCode(rt)))),
            Err(E::Internal(m)) => Err(m),
            Err(e) => Err(e.public_message()),
        }
    }
    fn build(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        self.build_with(req, None, false)
    }
    fn build_quick(&self, req: &BuildRequest, compile_max: std::time::Duration) -> Result<Built, BuildError> {
        self.build_with(req, Some(compile_max), false)
    }
    fn build_host(&self, req: &BuildRequest) -> Result<Built, BuildError> {
        self.build_with(req, None, true)
    }
    fn langs(&self) -> Vec<Lang> {
        vec![Lang::Js, Lang::Python, Lang::Wasm]
    }
    fn label(&self) -> String {
        let c = self.b.config();
        let shared = if c.shared_runtime { format!("; js/python on shared runtimes, apps up to {} KiB", c.shared_max_app_bytes >> 10) } else { String::new() };
        format!("preview (crates/spark-builder: js, python, wasm; target {}{shared})", c.target.as_deref().unwrap_or("host"))
    }
}
