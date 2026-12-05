// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! spark-signer build-sign --account N --app NAME --seq N --wasm FILE [--bundle FILE]
//!     [--target T] [--epoch N] [--key FILE] --out-cwasm FILE --out FILE
//!     THE way to a signature, and the only one a production key has: the customer's `.wasm` goes
//!     through the deploy check and the pinned compiler (`spark_deploy::Compiler::build`,
//!     compiler: $SPARK_WASMTIME_CLI), then the manifest of what came out is signed. Writes the
//!     artifact and the 312-byte envelope (key id | signature | manifest); a refused binary
//!     leaves neither. `--target`: the cell's triple (omitted: an executor on this host, dev).
//! spark-signer test-sign-cwasm --account N --app NAME --seq N --kind module|component --code FILE
//!     [--bundle FILE] --target T [--epoch N] [--cpu-features MASK] [--key FILE] --out FILE
//!     TESTS ONLY: signs a manifest for a ready `.cwasm`, which nothing has checked. Refuses a
//!     key that is not marked TEST.
//! spark-signer keygen <dir>
//!     the suites' TEST key (`<dir>/test-signing.key`, mode 600) and the keyset trusting it
//!     (`<dir>/trusted.keys`); keeps what is already there
//! spark-signer verify <trusted.keys> <envelope> <code> [bundle]
//! spark-signer bench <file>...
//!     what an executor pays per artifact on this host: SHA-256 of the bytes, one ed25519 check
use spark_manifest::{Manifest, Role, TrustedKey, WASMTIME_VERSION, hex, open};
use spark_deploy::{BuildError, Compiler};
use spark_signer::{BuildRequest, BuildSigner, SignError, TestSigner, dev_key_path, keygen, sha256, unhex32};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

fn die(msg: impl AsRef<str>) -> ! {
    eprintln!("spark-signer: {}", msg.as_ref());
    std::process::exit(2)
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| die(format!("{path}: {e}")))
}

fn keyset(path: &str) -> Vec<TrustedKey> {
    let text = String::from_utf8(read(path)).unwrap_or_else(|_| die(format!("{path}: not text")));
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('#').next().unwrap().split_whitespace().collect();
            match f.as_slice() {
                ["ed25519", key, class, ..] => Some(TrustedKey { key: unhex32(key).unwrap_or_else(|| die(format!("{path}: bad key"))), test: *class != "prod" }),
                _ => None,
            }
        })
        .collect()
}

/// `--name value` pairs of one command; a name the command does not have is an error.
struct Options<'a> {
    cmd: &'static str,
    map: HashMap<&'a str, &'a str>,
}

fn options<'a>(cmd: &'static str, rest: &[&'a str], known: &[&str]) -> Options<'a> {
    let mut map = HashMap::new();
    for kv in rest.chunks(2) {
        match kv {
            [k, v] if k.starts_with("--") && known.contains(&&k[2..]) => map.insert(&k[2..], *v),
            [k, ..] => die(format!("{cmd}: {k}: options are --name value pairs; names: {}", known.join(", "))),
            [] => unreachable!(),
        };
    }
    Options { cmd, map }
}

impl<'a> Options<'a> {
    fn get(&self, k: &str) -> Option<&'a str> {
        self.map.get(k).copied()
    }

    fn need(&self, k: &str) -> &'a str {
        self.get(k).unwrap_or_else(|| die(format!("{}: --{k} is required", self.cmd)))
    }

    fn num(&self, k: &str, default: Option<u64>) -> u64 {
        match (self.get(k), default) {
            (Some(v), _) => v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok()).unwrap_or_else(|| die(format!("{}: --{k} is not a number", self.cmd))),
            (None, Some(d)) => d,
            (None, None) => die(format!("{}: --{k} is required", self.cmd)),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", dir] => {
            let s = keygen(Path::new(dir)).unwrap_or_else(|e| die(e));
            println!("TEST signing key {} in {dir} (suites only; never for production)", hex(&s.key_id()));
        }
        ["build-sign", rest @ ..] => {
            let o = options("build-sign", rest, &["account", "app", "seq", "wasm", "bundle", "target", "epoch", "key", "out-cwasm", "out"]);
            let (out_cwasm, out) = (o.need("out-cwasm"), o.need("out"));
            // Whatever happens below, a refused binary leaves no artifact and no envelope behind.
            let _ = std::fs::remove_file(out_cwasm);
            let _ = std::fs::remove_file(out);
            let wasm = read(o.need("wasm"));
            let bundle = o.get("bundle").map(read);
            let req = BuildRequest { account: o.num("account", None), app: o.need("app"), seq: o.num("seq", None), bundle: bundle.as_deref(), epoch: o.num("epoch", Some(0)) as u32 };
            let signer = BuildSigner::load(&o.get("key").map_or_else(dev_key_path, |p| p.into())).unwrap_or_else(|e| die(e));
            let compiler = Compiler::from_env(o.get("target")).unwrap_or_else(|e| die(e.to_string()));
            let scratch = Path::new(out_cwasm).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let built = signer.sign_build(&compiler, &wasm, &req, scratch).unwrap_or_else(|e| {
                eprintln!("spark-signer: {}: {e}; nothing is signed", o.need("wasm"));
                // 1: the binary is refused (the customer's error); 2: our side.
                std::process::exit(if matches!(e, SignError::Build(BuildError::Internal(_))) { 2 } else { 1 })
            });
            std::fs::write(out_cwasm, &built.cwasm).unwrap_or_else(|e| die(format!("{out_cwasm}: {e}")));
            std::fs::write(out, built.envelope).unwrap_or_else(|e| die(format!("{out}: {e}")));
            println!("spark-signer: {}: {}; signed for {} with {} key {}", o.need("wasm"), built.checked, built.manifest.target(), if signer.is_test() { "TEST" } else { "production" }, hex(&signer.key_id()));
        }
        ["test-sign-cwasm", rest @ ..] => {
            let o = options("test-sign-cwasm", rest, &["account", "app", "seq", "kind", "code", "bundle", "target", "epoch", "cpu-features", "key", "out"]);
            // The key first: with a key that is not a test key this command does nothing at all.
            let signer = TestSigner::load(&o.get("key").map_or_else(dev_key_path, |p| p.into())).unwrap_or_else(|e| die(e));
            let code = read(o.need("code"));
            let bundle = o.get("bundle").map(read).map(|b| (sha256(&b), b.len() as u64));
            let component = match o.need("kind") {
                "module" => false,
                "component" => true,
                _ => die("test-sign-cwasm: --kind is module or component"),
            };
            let m = Manifest::new(o.num("account", None), o.need("app"), o.num("seq", None), component, sha256(&code), code.len() as u64, bundle, o.need("target"), WASMTIME_VERSION, o.num("cpu-features", Some(0)), o.num("epoch", Some(0)) as u32)
                .unwrap_or_else(|| die("test-sign-cwasm: app, target or artifact does not fit the manifest (docs/ARTIFACT_SIGNING.md §1)"));
            std::fs::write(o.need("out"), signer.sign(&m)).unwrap_or_else(|e| die(format!("{}: {e}", o.need("out"))));
            eprintln!("spark-signer: TEST signature under an artifact nothing has checked ({}); for the suites only", o.need("code"));
        }
        ["verify", keys, envelope, code, bundle @ ..] => {
            let m = open(&read(envelope), &keyset(keys)).unwrap_or_else(|e| die(e.as_str()));
            let code = read(code);
            if m.role_of(&sha256(&code), code.len() as u64) != Some(Role::Code) {
                die("the manifest does not name this code");
            }
            match (bundle, m.bundle) {
                ([], None) => {}
                ([b], Some(_)) if { let b = read(b); m.role_of(&sha256(&b), b.len() as u64) == Some(Role::Bundle) } => {}
                _ => die("the manifest names another bundle"),
            }
            println!("ok: account {} app {} seq {} {} target {} wasmtime {} epoch {}", m.account, String::from_utf8_lossy(m.app()), m.seq, if m.component { "component" } else { "module" }, m.target(), m.wasmtime(), m.epoch);
        }
        ["bench", files @ ..] if !files.is_empty() => {
            let signer = TestSigner::from_seed(&[7; 32]);
            let trust = [TrustedKey { key: signer.public(), test: true }];
            println!("| artifact (this host, not hardware) | size | SHA-256 | rate | ed25519 verify + manifest (median of 200) |\n|---|---|---|---|---|");
            for f in files {
                let data = read(f);
                let mut best = u128::MAX;
                let mut hash = [0u8; 32];
                for _ in 0..3 {
                    let t = Instant::now();
                    hash = sha256(&data);
                    best = best.min(t.elapsed().as_micros());
                }
                let env = signer.sign(&Manifest::new(1, "bench", 1, false, hash, data.len() as u64, None, "x86_64-unknown-none", WASMTIME_VERSION, 0, 0).unwrap_or_else(|| die(format!("{f}: empty"))));
                let mut v: Vec<u128> = (0..200)
                    .map(|_| {
                        let t = Instant::now();
                        assert!(open(std::hint::black_box(&env), &trust).is_ok());
                        t.elapsed().as_nanos()
                    })
                    .collect();
                v.sort();
                let name = Path::new(f).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                println!("| {name} | {:.1} MB | {:.1} ms | {:.0} MB/s | {} µs |", data.len() as f64 / 1e6, best as f64 / 1e3, data.len() as f64 / best.max(1) as f64, v[100] / 1000);
            }
        }
        _ => die(
            "usage: build-sign --account N --app NAME --seq N --wasm FILE [--bundle FILE] [--target T] [--epoch N] [--key FILE] --out-cwasm FILE --out FILE | test-sign-cwasm --account N --app NAME --seq N --kind module|component --code FILE [--bundle FILE] --target T [--epoch N] [--cpu-features MASK] [--key FILE] --out FILE (TEST key only) | keygen <dir> | verify <trusted.keys> <envelope> <code> [bundle] | bench <file>...",
        ),
    }
}
