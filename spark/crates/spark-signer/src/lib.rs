// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The builder's side of docs/ARTIFACT_SIGNING.md: holds a signing key and puts a signature under
//! a manifest.
//!
//! Two signers, and the difference between them is the point (docs/ARTIFACT_SIGNING.md §2,
//! docs/DEPLOY_CHECK.md §7):
//!
//! * [`BuildSigner`] — the build service's. It takes a key of either class and has exactly one
//!   signing operation, [`BuildSigner::sign_build`]: the customer's `.wasm` goes through
//!   `spark_deploy::Compiler::build` (the deploy check: no start function, bounded start-up work;
//!   then the pinned compiler with the cell's flags), and the signature goes under a manifest that
//!   names the artifact that came out. It cannot be handed a `.cwasm`, a hash or a manifest.
//!   Its second operation, [`BuildSigner::sign_app`], signs an app on a shared language runtime
//!   (docs/SHARED_RUNTIME.md): the code it names is a [`Runtime`] that only
//!   [`BuildSigner::compile_runtime`] makes — the same deploy check and pinned compiler.
//! * [`TestSigner`] — the suites'. It signs any manifest (a `.cwasm` compiled around the deploy
//!   check, a manifest that names junk, 240 bytes that are no manifest at all): the refusal checks
//!   need exactly that. It exists only for a key marked TEST — a key file without the test tag is
//!   not loaded — and a production image does not trust a test key (`SPARK_SIGN_PROD=1`).
//!
//! So a production key signs only what the deploy check passed, and what a test key signed runs
//! only where test keys are trusted. In this repository the only key there is, is the suites' TEST
//! key — made by `spark-signer keygen` when the suites are built, kept in `build/sign/` outside
//! git, flagged `test` in the keyset the builds bake.
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};
use spark_deploy::{BuildError, Checked, Compiler, Kind};
use spark_manifest::{ENVELOPE_LEN, MANIFEST_LEN, Manifest, WASMTIME_VERSION, key_id, seal};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// First word of a test key file: the suites' key, trusted by test builds only.
pub const TEST_KEY_TAG: &str = "uno-spark-TEST-signing-key-v1";
/// First word of a production key file. Nothing in this repository makes one (`keygen` makes test
/// keys only); [`BuildSigner`] alone loads it.
pub const PROD_KEY_TAG: &str = "uno-spark-signing-key-v1";
pub const KEY_FILE: &str = "test-signing.key";
pub const KEYSET_FILE: &str = "trusted.keys";

/// Who and what a build is for — everything in a manifest that is not a property of the artifact.
/// The kind of code, its hash and length, the target and the Wasmtime version are not here: the
/// signer takes them from the build it has just made, never from the caller.
pub struct BuildRequest<'a> {
    pub account: u64,
    pub app: &'a str,
    /// Deploy sequence of the app (docs/ARTIFACT_SIGNING.md §5).
    pub seq: u64,
    /// The version's file tree as `Bundle::to_blob` bytes, if it has one.
    pub bundle: Option<&'a [u8]>,
    /// Builder epoch (docs/ARTIFACT_SIGNING.md §5).
    pub epoch: u32,
}

/// What [`BuildSigner::sign_build`] hands back: the artifact it compiled and the envelope that
/// names exactly these bytes.
pub struct SignedBuild {
    pub envelope: [u8; ENVELOPE_LEN],
    pub cwasm: Vec<u8>,
    pub manifest: Manifest,
    /// What the deploy check found in the binary.
    pub checked: Checked,
}

/// Why nothing was signed.
#[derive(Debug)]
pub enum SignError {
    /// The deploy check or the compiler refused the binary, or the build failed on our side.
    Build(BuildError),
    /// The build is fine but who/what it is for does not fit a manifest.
    Request(&'static str),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignError::Build(e) => write!(f, "{e}"),
            SignError::Request(e) => write!(f, "nothing signed: {e}"),
        }
    }
}

impl std::error::Error for SignError {}

fn load_key(path: &Path) -> Result<(SigningKey, bool), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e} (run `make sign-keys`)", path.display()))?;
    let mut words = text.split_whitespace();
    let test = match words.next() {
        Some(TEST_KEY_TAG) => true,
        Some(PROD_KEY_TAG) => false,
        _ => return Err(format!("{}: not a Spark signing key", path.display())),
    };
    let seed = words.next().and_then(unhex32).ok_or_else(|| format!("{}: bad key", path.display()))?;
    Ok((SigningKey::from_bytes(&seed), test))
}

/// The build service's signer: signs what it has itself checked and compiled, and nothing else.
pub struct BuildSigner {
    key: SigningKey,
    test: bool,
}

impl BuildSigner {
    /// A key file of either class (first word [`TEST_KEY_TAG`] or [`PROD_KEY_TAG`]).
    pub fn load(path: &Path) -> Result<BuildSigner, String> {
        load_key(path).map(|(key, test)| BuildSigner { key, test })
    }

    /// Whether the key is a test key (its file says so).
    pub fn is_test(&self) -> bool {
        self.test
    }

    pub fn public(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn key_id(&self) -> [u8; 8] {
        key_id(&self.public())
    }

    /// The whole path from a customer's binary to a signature: `compiler.build` (deploy check,
    /// then the pinned compiler; `scratch` holds its temporary files), a manifest for the artifact
    /// that came out, the signature. A binary the check or the compiler refuses is not signed:
    /// the error is returned before the key is touched.
    ///
    /// The manifest's target is the compiler's (`None`: this host, a dev executor); the kind of
    /// code is what the binary is; the CPU feature mask is 0 — `spark_deploy::engine_flags` turn
    /// on nothing beyond the target's baseline.
    pub fn sign_build(&self, compiler: &Compiler, wasm: &[u8], req: &BuildRequest, scratch: &Path) -> Result<SignedBuild, SignError> {
        let (checked, cwasm) = compiler.build_bytes(wasm, scratch).map_err(SignError::Build)?;
        let target = compiler.target.as_deref().unwrap_or(spark_manifest::OWN_TARGET);
        let bundle = req.bundle.map(|b| (sha256(b), b.len() as u64));
        let manifest = Manifest::new(req.account, req.app, req.seq, checked.kind == Kind::Component, sha256(&cwasm), cwasm.len() as u64, bundle, target, WASMTIME_VERSION, 0, req.epoch)
            .ok_or(SignError::Request("the app name (1..=63 printable ASCII bytes), the target or an empty file set does not fit a manifest (docs/ARTIFACT_SIGNING.md §1)"))?;
        let envelope = sign_raw(&self.key, &manifest.encode());
        Ok(SignedBuild { envelope, cwasm, manifest, checked })
    }
}

/// A shared language runtime (docs/SHARED_RUNTIME.md) this signer compiled: the code artifact
/// every app of the language runs on (`spark_core::package`: the cwasm, with the base bundle of
/// files the runtime reads appended). Only [`BuildSigner::compile_runtime`] makes one, so
/// [`BuildSigner::sign_app`] still signs nothing the deploy check and the pinned compiler have not
/// seen.
pub struct Runtime {
    code: Vec<u8>,
    hash: [u8; 32],
    target: String,
    checked: Checked,
}

impl Runtime {
    /// The code artifact (what the manifests of its apps name).
    pub fn code(&self) -> &[u8] {
        &self.code
    }
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn target(&self) -> &str {
        &self.target
    }
    pub fn checked(&self) -> &Checked {
        &self.checked
    }
}

/// What [`BuildSigner::sign_app`] hands back: the envelope of one app on a shared runtime. The
/// code is the runtime's ([`Runtime::code`]).
pub struct SignedApp {
    pub envelope: [u8; ENVELOPE_LEN],
    pub manifest: Manifest,
}

impl BuildSigner {
    /// A shared runtime: `wasm` (the runtime component, built from the repository's toolchain,
    /// not from a participant's code) through the deploy check and the pinned compiler like any
    /// build, with `base` (a `Bundle::to_blob`, the files every app of the runtime reads) appended.
    /// Only a component is a runtime (the apps' code comes in through `uno:spark/loader`).
    pub fn compile_runtime(&self, compiler: &Compiler, wasm: &[u8], base: Option<&[u8]>, scratch: &Path) -> Result<Runtime, SignError> {
        let (checked, cwasm) = compiler.build_bytes(wasm, scratch).map_err(SignError::Build)?;
        if checked.kind != Kind::Component {
            return Err(SignError::Request("a shared runtime must be a component"));
        }
        let code = match base {
            Some(b) => spark_core::package::pack(&cwasm, b),
            None => cwasm,
        };
        let target = compiler.target.as_deref().unwrap_or(spark_manifest::OWN_TARGET).to_string();
        Ok(Runtime { hash: sha256(&code), code, target, checked })
    }

    /// [`BuildSigner::compile_runtime`] that keeps what it compiled in `cache` (`<cache>.code` and
    /// `<cache>.seal`) and takes it from there next time: a restart of the builder does not
    /// compile the runtimes again (a minute, during which the apps on them wait). The seal is this
    /// key's signature over the toolchain output, the base bundle, the compiler (the CLI's bytes,
    /// the target, the flags) and the code, so what is read back is what this signer compiled from
    /// these very inputs: a code file changed on disk, or one from another compiler, toolchain or
    /// key, is compiled again. The deploy check runs either way. `Ok((runtime, true))`: from the
    /// cache.
    pub fn compile_runtime_cached(&self, compiler: &Compiler, wasm: &[u8], base: Option<&[u8]>, scratch: &Path, cache: &Path) -> Result<(Runtime, bool), SignError> {
        let file = |ext: &str| {
            let mut p = cache.as_os_str().to_owned();
            p.push(ext);
            PathBuf::from(p)
        };
        let (code_path, seal_path) = (file(".code"), file(".seal"));
        let checked = spark_deploy::check_wasm(wasm).map_err(|r| SignError::Build(BuildError::Refused(r)))?;
        if checked.kind != Kind::Component {
            return Err(SignError::Request("a shared runtime must be a component"));
        }
        let cli = std::fs::read(&compiler.wasmtime_cli).map_err(|e| SignError::Build(BuildError::Internal(format!("{}: {e}", compiler.wasmtime_cli.display()))))?;
        let inputs = runtime_inputs(compiler, &cli, wasm, base);
        let target = compiler.target.as_deref().unwrap_or(spark_manifest::OWN_TARGET).to_string();
        if let (Ok(code), Ok(seal)) = (std::fs::read(&code_path), std::fs::read(&seal_path)) {
            let hash = sha256(&code);
            let sealed = <[u8; spark_manifest::SIG_LEN]>::try_from(seal.as_slice())
                .is_ok_and(|sig| spark_manifest::verify_raw(&self.public(), &runtime_seal_msg(&inputs, &hash), &sig));
            if sealed {
                return Ok((Runtime { code, hash, target, checked }, true));
            }
        }
        let rt = self.compile_runtime(compiler, wasm, base, scratch)?;
        let seal = self.key.sign(&runtime_seal_msg(&inputs, &rt.hash)).to_bytes();
        // Code first, seal last, each whole or not at all: a seal on disk names code that is there.
        let _ = std::fs::remove_file(&seal_path);
        let put = |path: &Path, data: &[u8]| -> std::io::Result<()> {
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, data)?;
            std::fs::rename(&tmp, path)
        };
        if let Err(e) = put(&code_path, &rt.code).and_then(|_| put(&seal_path, &seal)) {
            // Not kept: compiled again next time, nothing worse.
            eprintln!("[spark-signer] runtime cache {}: {e}", cache.display());
        }
        Ok((rt, false))
    }

    /// An app on a shared runtime: the manifest names the runtime's code (hash, length, target)
    /// and the app's own bundle (its code and files, `req.bundle`, which the runtime loads).
    pub fn sign_app(&self, rt: &Runtime, req: &BuildRequest) -> Result<SignedApp, SignError> {
        let bundle = req.bundle.map(|b| (sha256(b), b.len() as u64));
        let manifest = Manifest::new(req.account, req.app, req.seq, true, rt.hash, rt.code.len() as u64, bundle, &rt.target, WASMTIME_VERSION, 0, req.epoch)
            .ok_or(SignError::Request("the app name (1..=63 printable ASCII bytes), the target or an empty file set does not fit a manifest (docs/ARTIFACT_SIGNING.md §1)"))?;
        let envelope = sign_raw(&self.key, &manifest.encode());
        Ok(SignedApp { envelope, manifest })
    }
}

/// What a cached runtime's seal covers besides its code (`compile_runtime_cached`).
fn runtime_inputs(compiler: &Compiler, cli: &[u8], wasm: &[u8], base: Option<&[u8]>) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [&sha256(cli)[..], &sha256(wasm)[..], &base.map(sha256).unwrap_or_default()[..], &[base.is_some() as u8][..]] {
        h.update(part);
    }
    let kind = Kind::Component;
    let target = compiler.target.as_deref().unwrap_or(spark_manifest::OWN_TARGET);
    for word in std::iter::once(target).chain(spark_deploy::cpu_flags(compiler.target.as_deref()).iter().copied()).chain(spark_deploy::engine_flags(kind)).chain([WASMTIME_VERSION]) {
        h.update((word.len() as u32).to_le_bytes());
        h.update(word.as_bytes());
    }
    h.finalize().into()
}

/// The signed message of a runtime seal: a tag, then two hashes — 91 bytes, never a manifest
/// (`MANIFEST_LEN`), so a seal is no signature a cell would take.
const RUNTIME_SEAL_TAG: &[u8; 27] = b"uno-spark-runtime-cache-v1\0";
const _: () = assert!(RUNTIME_SEAL_TAG.len() + 64 != MANIFEST_LEN);

fn runtime_seal_msg(inputs: &[u8; 32], code: &[u8; 32]) -> Vec<u8> {
    [&RUNTIME_SEAL_TAG[..], inputs, code].concat()
}

fn sign_raw(key: &SigningKey, manifest: &[u8; MANIFEST_LEN]) -> [u8; ENVELOPE_LEN] {
    seal(key_id(&key.verifying_key().to_bytes()), &key.sign(manifest).to_bytes(), manifest)
}

/// TESTS ONLY: signs any manifest, whatever it names — an artifact compiled around the deploy
/// check, junk, bytes that are no manifest. Works with a test key and with nothing else.
pub struct TestSigner {
    key: SigningKey,
}

impl TestSigner {
    /// A key that never was a file: unit tests, the suites' "foreign" key, the benchmark.
    pub fn from_seed(seed: &[u8; 32]) -> TestSigner {
        TestSigner { key: SigningKey::from_bytes(seed) }
    }

    /// Only a key file marked TEST. A production key is refused: it signs through
    /// [`BuildSigner::sign_build`] and no other way.
    pub fn load(path: &Path) -> Result<TestSigner, String> {
        match load_key(path)? {
            (key, true) => Ok(TestSigner { key }),
            (_, false) => Err(format!("{}: not a Spark TEST signing key: signing an artifact that did not come out of the deploy check is for the suites' test key only", path.display())),
        }
    }

    /// The same test key on the build path (what the suites deploy end to end with).
    pub fn builder(&self) -> BuildSigner {
        BuildSigner { key: self.key.clone(), test: true }
    }

    pub fn public(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn key_id(&self) -> [u8; 8] {
        key_id(&self.public())
    }

    pub fn sign(&self, m: &Manifest) -> [u8; ENVELOPE_LEN] {
        self.sign_bytes(&m.encode())
    }

    /// Signs any 240 bytes — the suites use it to show that a signature over a manifest that does
    /// not parse is refused as well.
    pub fn sign_bytes(&self, manifest: &[u8; MANIFEST_LEN]) -> [u8; ENVELOPE_LEN] {
        sign_raw(&self.key, manifest)
    }
}

pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = ((b[2 * i] as char).to_digit(16)? * 16 + (b[2 * i + 1] as char).to_digit(16)?) as u8;
    }
    Some(out)
}

/// Where the suites' test key lives: `SPARK_SIGN_KEY`; else `<repo>/build/sign/test-signing.key`
/// of the tree this was built in; else, for a binary carried to another machine (the hardware
/// stand's gateway package), the file next to the executable.
pub fn dev_key_path() -> PathBuf {
    if let Some(p) = std::env::var_os("SPARK_SIGN_KEY").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../build/sign").join(KEY_FILE);
    let beside = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(KEY_FILE)));
    match beside {
        Some(b) if !built.exists() && b.exists() => b,
        _ => built,
    }
}

/// Make the test key in `dir` if there is none, and the keyset that trusts exactly it (flagged
/// `test`). Leaves existing files alone, so images already built keep matching the key.
pub fn keygen(dir: &Path) -> Result<TestSigner, String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(KEY_FILE);
    if !path.exists() {
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("/dev/urandom: {e}"))?;
        let tmp = dir.join(format!(".{KEY_FILE}.{}", std::process::id()));
        let text = format!("{TEST_KEY_TAG} {}\n# TEST key of the Spark suites. Made at build time, not in git. Never for hardware in production.\n", spark_manifest::hex(&seed));
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).and_then(|mut f| f.write_all(text.as_bytes())).map_err(|e| format!("{}: {e}", tmp.display()))?;
        // Two suites starting at once: the first rename wins, both then load the same key.
        if std::fs::hard_link(&tmp, &path).is_err() && !path.exists() {
            return Err(format!("{}: cannot create", path.display()));
        }
        let _ = std::fs::remove_file(&tmp);
    }
    let signer = TestSigner::load(&path)?;
    let set = dir.join(KEYSET_FILE);
    let text = format!(
        "# Keys the Spark builds in this tree trust (docs/ARTIFACT_SIGNING.md §3). TEST key only.\ned25519 {} test suites-{}\nmin-epoch 0\ncpu-features 0\n",
        spark_manifest::hex(&signer.public()),
        spark_manifest::hex(&signer.key_id())
    );
    if std::fs::read_to_string(&set).ok().as_deref() != Some(&text) {
        let tmp = dir.join(format!(".{KEYSET_FILE}.{}", std::process::id()));
        std::fs::write(&tmp, &text).and_then(|_| std::fs::rename(&tmp, &set)).map_err(|e| format!("{}: {e}", set.display()))?;
    }
    Ok(signer)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_manifest::{Refusal, TrustedKey, WASMTIME_VERSION, open};

    fn manifest(seq: u64) -> Manifest {
        Manifest::new(7, "shop-bot", seq, false, [1; 32], 4096, Some(([2; 32], 100)), "x86_64-unknown-none", WASMTIME_VERSION, 0, 0).unwrap()
    }

    // RFC 8032 §7.1 TEST 1: the signing half is the library we think it is.
    #[test]
    fn rfc8032_public_key_and_signature() {
        let s = TestSigner::from_seed(&unhex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap());
        assert_eq!(spark_manifest::hex(&s.public()), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(spark_manifest::hex(&s.key.sign(b"").to_bytes()), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    }

    #[test]
    fn signed_manifest_opens_only_under_its_key_and_only_whole() {
        let (ours, other) = (TestSigner::from_seed(&[3; 32]), TestSigner::from_seed(&[4; 32]));
        let trust = [TrustedKey { key: ours.public(), test: true }];
        let m = manifest(9);
        let env = ours.sign(&m);
        assert_eq!(env.len(), 312);
        assert_eq!(open(&env, &trust), Ok(m));
        // A foreign key: unknown by id; and with our key id pasted over its own, a bad signature.
        let mut foreign = other.sign(&m);
        assert_eq!(open(&foreign, &trust), Err(Refusal::UnknownKey));
        foreign[..8].copy_from_slice(&ours.key_id());
        assert_eq!(open(&foreign, &trust), Err(Refusal::BadSignature));
        // Every single bit of the envelope matters.
        for at in 0..ENVELOPE_LEN {
            let mut e = env;
            e[at] ^= 0x10;
            assert!(open(&e, &trust).is_err(), "byte {at}");
        }
        for cut in [0, 1, 8, 72, 311] {
            assert!(open(&env[..cut], &trust).is_err(), "cut {cut}");
        }
        // Rotation: two keys in the image, either signs; a key taken out of the image no longer does.
        let both = [TrustedKey { key: other.public(), test: false }, trust[0]];
        assert_eq!(open(&env, &both), Ok(m));
        assert_eq!(open(&other.sign(&m), &both), Ok(m));
        assert_eq!(open(&env, &both[..1]), Err(Refusal::UnknownKey));
    }

    #[test]
    fn a_valid_signature_over_a_manifest_that_does_not_parse_is_refused() {
        let s = TestSigner::from_seed(&[3; 32]);
        let trust = [TrustedKey { key: s.public(), test: true }];
        assert_eq!(open(&s.sign_bytes(&[0x5a; MANIFEST_LEN]), &trust), Err(Refusal::Malformed));
        let mut future = manifest(1).encode();
        future[12] = 2;
        assert_eq!(open(&s.sign_bytes(&future), &trust), Err(Refusal::Format));
    }

    #[test]
    fn keygen_is_stable_and_marks_the_key_test() {
        let dir = std::env::temp_dir().join(format!("spark-signer-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = keygen(&dir).unwrap();
        let b = keygen(&dir).unwrap();
        assert_eq!(a.public(), b.public());
        let set = std::fs::read_to_string(dir.join(KEYSET_FILE)).unwrap();
        assert!(set.contains(&format!("ed25519 {} test ", spark_manifest::hex(&a.public()))));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join(KEY_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::write(dir.join("plain.key"), spark_manifest::hex(&[1; 32])).unwrap();
        assert!(TestSigner::load(&dir.join("plain.key")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A module with a start function, by hand: type () -> (), one function, start = it.
    const WITH_START: &[u8] = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x08\x01\0\x0a\x04\x01\x02\0\x0b";
    /// The same without the start section.
    const PLAIN: &[u8] = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x0a\x04\x01\x02\0\x0b";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("spark-signer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A production key as a file: the tag, and a seed that is nobody's key.
    fn prod_key_file(dir: &Path) -> PathBuf {
        let path = dir.join("prod.key");
        std::fs::write(&path, format!("{PROD_KEY_TAG} {}\n", spark_manifest::hex(&[9; 32]))).unwrap();
        path
    }

    fn request() -> BuildRequest<'static> {
        BuildRequest { account: 7, app: "shop-bot", seq: 3, bundle: None, epoch: 0 }
    }

    #[test]
    fn the_test_signer_does_not_load_a_key_that_is_not_marked_test() {
        let dir = scratch("class");
        let prod = prod_key_file(&dir);
        let e = TestSigner::load(&prod).err().expect("a production key in the test signer");
        assert!(e.contains("not a Spark TEST signing key"), "{e}");
        // The build signer takes both classes and knows which it holds.
        assert!(!BuildSigner::load(&prod).unwrap().is_test());
        let test = keygen(&dir).unwrap();
        assert!(BuildSigner::load(&dir.join(KEY_FILE)).unwrap().is_test());
        assert!(test.builder().is_test());
        // No tag at all: nobody loads it.
        std::fs::write(dir.join("plain.key"), spark_manifest::hex(&[1; 32])).unwrap();
        assert!(BuildSigner::load(&dir.join("plain.key")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_build_signer_signs_nothing_for_a_binary_the_deploy_check_refuses() {
        let dir = scratch("refuse");
        let signer = BuildSigner::load(&prod_key_file(&dir)).unwrap();
        // The check comes before the compiler: none is needed to be refused.
        let compiler = Compiler { wasmtime_cli: "/nonexistent/wasmtime".into(), target: Some("x86_64-unknown-none".into()) };
        match signer.sign_build(&compiler, WITH_START, &request(), &dir) {
            Err(SignError::Build(BuildError::Refused(spark_deploy::Refusal::StartFunction { .. }))) => {}
            Err(e) => panic!("refused for another reason: {e}"),
            Ok(_) => panic!("a binary with a start function was signed"),
        }
        // Nothing is left behind either (no artifact to pick up and sign some other way).
        assert_eq!(std::fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().file_name() != "prod.key").count(), 0);
        // Not a WebAssembly binary at all — a ready `.cwasm`, say — is refused the same way.
        assert!(matches!(signer.sign_build(&compiler, b"\x7fELF not wasm", &request(), &dir), Err(SignError::Build(BuildError::Refused(_)))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_build_signer_signs_what_the_compiler_made_of_the_checked_binary() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("build");
        // A stand-in for the pinned compiler: writes the size of its input as the "artifact".
        let cli = dir.join("fake-wasmtime");
        std::fs::write(&cli, "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift;; *.wasm) in=$1;; esac; shift; done\nprintf 'artifact of %s bytes' \"$(wc -c < \"$in\" | tr -d ' ')\" > \"$out\"\n").unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        let signer = BuildSigner::load(&prod_key_file(&dir)).unwrap();
        let compiler = Compiler { wasmtime_cli: cli, target: Some("x86_64-unknown-none".into()) };
        let blob = b"files of the version";
        let built = signer.sign_build(&compiler, PLAIN, &BuildRequest { bundle: Some(&blob[..]), ..request() }, &dir).unwrap();
        assert_eq!(built.cwasm, format!("artifact of {} bytes", PLAIN.len()).into_bytes());
        let trust = [TrustedKey { key: signer.public(), test: false }];
        let m = open(&built.envelope, &trust).unwrap();
        assert_eq!(m, built.manifest);
        assert_eq!(m.role_of(&sha256(&built.cwasm), built.cwasm.len() as u64), Some(spark_manifest::Role::Code));
        assert_eq!(m.role_of(&sha256(blob), blob.len() as u64), Some(spark_manifest::Role::Bundle));
        assert_eq!((m.account, m.app(), m.seq, m.component, m.target(), m.wasmtime(), m.cpu_features), (7, &b"shop-bot"[..], 3, false, "x86_64-unknown-none", WASMTIME_VERSION, 0));
        // A name that fits no manifest: built, but not signed.
        assert!(matches!(signer.sign_build(&compiler, PLAIN, &BuildRequest { app: "", ..request() }, &dir), Err(SignError::Request(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An empty component: the preamble alone.
    const COMPONENT: &[u8] = b"\0asm\x0d\0\x01\0";

    #[test]
    fn a_cached_runtime_is_taken_back_only_under_its_seal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("rtcache");
        // A stand-in compiler that counts its runs.
        let cli = dir.join("fake-wasmtime");
        let script = format!("#!/bin/sh\necho run >> {}/runs\nwhile [ $# -gt 0 ]; do case \"$1\" in -o) out=$2; shift;; esac; shift; done\nprintf 'native code' > \"$out\"\n", dir.display());
        std::fs::write(&cli, &script).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        let runs = || std::fs::read_to_string(dir.join("runs")).map(|s| s.lines().count()).unwrap_or(0);
        let signer = BuildSigner::load(&prod_key_file(&dir)).unwrap();
        let compiler = Compiler { wasmtime_cli: cli.clone(), target: Some("x86_64-unknown-none".into()) };
        let cache = dir.join("js-cell");
        let base = Some(&b"base files"[..]);
        let get = |s: &BuildSigner, c: &Compiler, base: Option<&[u8]>| s.compile_runtime_cached(c, COMPONENT, base, &dir.join("scratch"), &cache).unwrap();

        let (first, cached) = get(&signer, &compiler, base);
        assert!(!cached);
        assert_eq!(runs(), 1);
        let fresh = signer.compile_runtime(&compiler, COMPONENT, base, &dir.join("scratch")).unwrap();
        assert_eq!((first.code(), first.hash(), first.target()), (fresh.code(), fresh.hash(), fresh.target()));
        let runs_so_far = runs();
        // A restart: the same runtime, no compiler.
        let (again, cached) = get(&signer, &compiler, base);
        assert!(cached);
        assert_eq!((again.code(), again.hash(), again.checked()), (first.code(), first.hash(), first.checked()));
        assert_eq!(runs(), runs_so_far);

        // Code changed on disk: compiled again, and the cache is whole again afterwards.
        let mut code = std::fs::read(dir.join("js-cell.code")).unwrap();
        code[0] ^= 1;
        std::fs::write(dir.join("js-cell.code"), &code).unwrap();
        assert!(!get(&signer, &compiler, base).1);
        assert_eq!(runs(), runs_so_far + 1);
        assert!(get(&signer, &compiler, base).1);
        // A seal cut short, or none.
        std::fs::write(dir.join("js-cell.seal"), [0u8; 10]).unwrap();
        assert!(!get(&signer, &compiler, base).1);
        std::fs::remove_file(dir.join("js-cell.seal")).unwrap();
        assert!(!get(&signer, &compiler, base).1);
        assert!(get(&signer, &compiler, base).1);
        // Other inputs than the seal names: base bundle, compiler bytes, target, key.
        assert!(!get(&signer, &compiler, Some(&b"other files"[..])).1);
        assert!(!get(&signer, &compiler, None).1);
        assert!(get(&signer, &compiler, None).1);
        std::fs::write(&cli, format!("{script}# another build of the compiler\n")).unwrap();
        assert!(!get(&signer, &compiler, None).1);
        assert!(!get(&signer, &Compiler { target: None, ..compiler.clone() }, None).1);
        let other = keygen(&dir).unwrap().builder();
        assert!(!get(&other, &Compiler { target: None, ..compiler.clone() }, None).1);
        assert!(get(&other, &Compiler { target: None, ..compiler.clone() }, None).1);
        // The deploy check still runs: a core module is no runtime, cached or not.
        assert!(matches!(signer.compile_runtime_cached(&compiler, PLAIN, None, &dir, &cache), Err(SignError::Request(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
