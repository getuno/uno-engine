// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `spark-builder`: the preview builder from the command line (debugging, smoke tests, the node's
//! key). The service path is the library (`spark_builder::Builder`), called by spark-serve.
use spark_builder::{BuildRequest, Builder, BuilderConfig, SourceKind};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:
  spark-builder build --kind js|python|wasm <file|dir.tar.gz> -o <out-dir> [--name APP] [--account N] [--seq N]
                      [--entry PATH] [--key FILE]
      builds, checks, compiles and signs; writes <out>/app.cwasm, app.sig (signed manifest),
      app.files (bundle blob, if any) and prints the report. Refusals: exit 1, the participant's
      message on stderr. Key: --key, else SPARK_BUILD_KEY, else the suites' TEST key (make sign-keys).
  spark-builder keygen <dir> [--label NAME]
      makes <dir>/signing.key (production class, 0600, never overwritten) and <dir>/trusted.keys
      (the line for the gateway's SPARK_SIGN_PUBKEYS).
  spark-builder check
      checks the toolchains and limits of this node (SPARK_TOOLS_ROOT, SPARK_NODE, SPARK_PY314,
      SPARK_PY_COMP, SPARK_WASMTIME_CLI, SPARK_BUILD_DIR, SPARK_BUILD_NETWORK) and prints them.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("build") => build(&args[1..]),
        Some("keygen") => keygen(&args[1..]),
        Some("check") => check(),
        _ => Err(USAGE.to_string()),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

struct Opts {
    pos: Vec<String>,
    named: Vec<(String, String)>,
}

fn opts(args: &[String], with_value: &[&str]) -> Result<Opts, String> {
    let (mut pos, mut named) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if with_value.contains(&a.as_str()) {
            named.push((a.clone(), it.next().ok_or_else(|| format!("{a} needs a value\n{USAGE}"))?.clone()));
        } else if a.starts_with('-') {
            return Err(format!("unknown option {a}\n{USAGE}"));
        } else {
            pos.push(a.clone());
        }
    }
    Ok(Opts { pos, named })
}

impl Opts {
    fn get(&self, k: &str) -> Option<&str> {
        self.named.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }
    fn num(&self, k: &str, default: u64) -> Result<u64, String> {
        self.get(k).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{k}: not a number: {v}")))
    }
}

fn builder(key: Option<&str>) -> Result<Builder, String> {
    let key = key.map(PathBuf::from).or_else(|| std::env::var_os("SPARK_BUILD_KEY").filter(|k| !k.is_empty()).map(PathBuf::from)).unwrap_or_else(spark_signer::dev_key_path);
    let signer = spark_signer::BuildSigner::load(&key)?;
    let mut cfg = BuilderConfig::from_env();
    // The build subprocesses never see the key file.
    if !cfg.hide_paths.contains(&key) {
        cfg.hide_paths.push(key);
    }
    Builder::new(cfg, signer)
}

fn build(args: &[String]) -> Result<ExitCode, String> {
    let o = opts(args, &["--kind", "-o", "--name", "--account", "--seq", "--entry", "--key"])?;
    let kind = o.get("--kind").and_then(SourceKind::parse).ok_or_else(|| format!("--kind js|python|wasm is required\n{USAGE}"))?;
    let [input] = o.pos.as_slice() else { return Err(USAGE.to_string()) };
    let out = PathBuf::from(o.get("-o").ok_or_else(|| format!("-o <out-dir> is required\n{USAGE}"))?);
    let source = std::fs::read(input).map_err(|e| format!("{input}: {e}"))?;
    let b = builder(o.get("--key"))?;
    let seq = o.num("--seq", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(1))?;
    let req = BuildRequest {
        account: o.num("--account", 1)?,
        name: o.get("--name").unwrap_or("app").to_string(),
        seq,
        kind,
        source,
        file_name: PathBuf::from(input).file_name().map(|n| n.to_string_lossy().into_owned()),
        entry: o.get("--entry").map(str::to_string),
    };
    match b.build(req) {
        Ok(built) => {
            std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
            let w = |name: &str, data: &[u8]| std::fs::write(out.join(name), data).map_err(|e| format!("{}: {e}", out.join(name).display()));
            w("app.cwasm", &built.cwasm)?;
            w("app.sig", &built.envelope)?;
            if built.bundle.entries() > 1 {
                w("app.files", &built.bundle.to_blob())?;
            }
            let key = if b.test_key() { "TEST key" } else { "production key" };
            let line = format!("{} {} seq {}: {} ({key} {})\n{}\n", built.name, kind.as_str(), built.seq, built.checked, spark_manifest::hex(&spark_manifest::key_id(&b.public_key())), built.report);
            w("report.txt", line.as_bytes())?;
            print!("{line}");
            if !built.report.warnings.is_empty() {
                println!("warnings:\n{}", built.report.warnings);
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("{}", e.public_message());
            if let spark_builder::BuildError::Internal(m) = &e {
                eprintln!("(internal: {m})");
            }
            Ok(ExitCode::from(1))
        }
    }
}

fn keygen(args: &[String]) -> Result<ExitCode, String> {
    let o = opts(args, &["--label"])?;
    let [dir] = o.pos.as_slice() else { return Err(USAGE.to_string()) };
    let m = spark_builder::keys::keygen(&PathBuf::from(dir), o.get("--label").unwrap_or("preview"))?;
    println!("private key: {} (0600; keep it on this node only)", m.key.display());
    println!("keyset for the gateway build: {} (SPARK_SIGN_PUBKEYS=<it> SPARK_SIGN_PROD=1)", m.keyset.display());
    println!("public key: {}  key id: {}", spark_manifest::hex(&m.public), spark_manifest::hex(&m.key_id));
    Ok(ExitCode::SUCCESS)
}

fn check() -> Result<ExitCode, String> {
    let cfg = BuilderConfig::from_env();
    println!("{cfg:#?}");
    for p in ["tools/js/build.mjs", "tools/js/node_modules/@bytecodealliance/componentize-js/package.json", "tools/py/build.py", "sdk/js/spark.js", "sdk/python/spark/__init__.py", "wit"] {
        let at = cfg.tools_root.join(p);
        println!("{} {}", if at.exists() { "ok     " } else { "MISSING" }, at.display());
    }
    // Any key does for the check: the signer is not used.
    let signer = spark_signer::TestSigner::from_seed(&[7; 32]).builder();
    Builder::new(cfg, signer)?;
    println!("ok: pinned compiler, compile limits wrapper, network isolation");
    Ok(ExitCode::SUCCESS)
}
