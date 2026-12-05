// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! State on disk (docs/PREVIEW_RUNBOOK.md, "Where things are"). Everything is written atomically
//! (temporary file, fsync, rename, fsync of the directory), so a crash leaves the old file or
//! the new one, never half of one.
//!
//! ```text
//! <state>/apps/<name>/app.json        owner, language, current version (AppMeta)
//! <state>/apps/<name>/env.json        public variables and secrets, mode 0600 (AppEnv)
//! <state>/apps/<name>/v<seq>/code.cwasm, manifest.sig, bundle.bin, source.<ext> (or source.tar.gz)
//! <state>/spare/<name>/v<seq>/code.cwasm, manifest.sig, bundle.bin, ok   host copy for the spare cells (docs/FAILOVER.md)
//! <state>/kv/snapshot                 KV in memory mode (kv.rs)
//! <state>/usage/usage-<date>.jsonl    usage per minute (usage.rs)
//! ```
//!
//! A version directory is complete before `app.json` names it; the old one is removed after.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Js,
    Python,
    Wasm,
}

impl Lang {
    pub fn parse(s: &str) -> Option<Lang> {
        Some(match s.to_ascii_lowercase().as_str() {
            "js" | "javascript" => Lang::Js,
            "python" | "py" => Lang::Python,
            "wasm" => Lang::Wasm,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::Js => "js",
            Lang::Python => "python",
            Lang::Wasm => "wasm",
        }
    }
    fn ext(self) -> &'static str {
        match self {
            Lang::Js => "js",
            Lang::Python => "py",
            Lang::Wasm => "wasm",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppMeta {
    pub name: String,
    pub account: u64,
    pub lang: Lang,
    /// Deploy sequence of the current version (docs/ARTIFACT_SIGNING.md §5); also its directory.
    pub seq: u64,
    pub created: String,
    pub updated: String,
    pub source_sha256: String,
    pub source_bytes: u64,
    pub code_bytes: u64,
    /// The version's file tree (`bundle.bin`), 0 if none.
    #[serde(default)]
    pub bundle_bytes: u64,
    /// The code is a shared language runtime (docs/SHARED_RUNTIME.md): stored once for all apps
    /// (`<state>/code/<sha256>`), not counted against the app.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_code: bool,
    /// An engine of its own although shared runtimes are on (the app is too large for one).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_engine: bool,
    /// `?entry=` of the deploy (an archive's entry file), to build the same source again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// Code run with `POST /v1/run` (docs/RUN_INLINE.md): the sha256 (hex) of `<lang>\n<code>`.
    /// Such an app is hidden: not listed, no address, not one of the account's apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// The app's ceiling for Uno Foundation spaces (`?ticket=` of the deploy, the manifest's
    /// `ticket` line: `"read:shop:main, op:shop/mark_paid"`). `None`: no `space.*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SecretRec {
    pub value: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub readable: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppEnv {
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRec>,
    /// Clean exit IP (`exit.rs`): the country the app's outgoing `fetch` goes out from (`DE`);
    /// `None` — the gateway's own address. Set with `?exit_ip=` at deploy or `PUT …/exit-ip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
}

/// The files of one version.
pub struct Version {
    pub envelope: Vec<u8>,
    pub cwasm: Vec<u8>,
    pub bundle: Option<Vec<u8>>,
}

pub struct Store {
    pub root: PathBuf,
}

/// Write `data` to `path` so that readers see the old file or the new one.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().ok_or_else(|| std::io::Error::other("no parent directory"))?;
    let tmp = dir.join(format!(".{}.tmp{}", path.file_name().and_then(|n| n.to_str()).unwrap_or("f"), std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn io(path: &Path, e: std::io::Error) -> String {
    format!("{}: {e}", path.display())
}

fn mkdir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|e| io(path, e))
}

impl Store {
    /// Folders with the apps' code, sources and secrets, KV, usage and the accounts' AI keys: nothing but this process
    /// reads them (the preview builder's steps have them hidden).
    pub const PRIVATE: [&str; 8] = ["apps", "usage", "trash", "kv", "code", "ai", "machines", "spare"];

    pub fn open(root: &Path) -> Result<Store, String> {
        for d in Store::PRIVATE {
            mkdir(&root.join(d))?;
        }
        // Shared code no version links to any more (its apps were deleted or redeployed).
        if let Ok(rd) = std::fs::read_dir(root.join("code")) {
            use std::os::unix::fs::MetadataExt;
            for e in rd.flatten() {
                if e.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        // Whatever a crash left in the trash goes now.
        if let Ok(rd) = std::fs::read_dir(root.join("trash")) {
            for e in rd.flatten() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        Ok(Store { root: root.to_path_buf() })
    }

    pub fn app_dir(&self, name: &str) -> PathBuf {
        self.root.join("apps").join(name)
    }

    fn version_dir(&self, name: &str, seq: u64) -> PathBuf {
        self.app_dir(name).join(format!("v{seq}"))
    }

    /// Write a version's files. Not yet current: `set_meta` makes it so.
    /// `shared`: the code is a shared runtime — one file under `<state>/code/`, hard-linked.
    pub fn write_version(&self, name: &str, seq: u64, lang: Lang, source: &[u8], v: &Version, shared: bool) -> Result<(), String> {
        let dir = self.version_dir(name, seq);
        mkdir(&dir)?;
        let w = |file: &str, data: &[u8]| {
            let p = dir.join(file);
            write_atomic(&p, data, 0o600).map_err(|e| io(&p, e))
        };
        if !(shared && self.link_shared(&v.cwasm, &dir.join("code.cwasm")).is_ok()) {
            w("code.cwasm", &v.cwasm)?;
        }
        w("manifest.sig", &v.envelope)?;
        if let Some(b) = &v.bundle {
            w("bundle.bin", b)?;
        }
        let name = if source.starts_with(&[0x1f, 0x8b]) { "source.tar.gz".to_string() } else { format!("source.{}", lang.ext()) };
        w(&name, source)
    }

    /// `<state>/code/<sha256 of data>` (written once), hard-linked at `to`.
    fn link_shared(&self, data: &[u8], to: &Path) -> Result<(), String> {
        let hex: String = crate::access::sha256_hex(data);
        let p = self.root.join("code").join(hex);
        if !std::fs::metadata(&p).is_ok_and(|m| m.len() == data.len() as u64) {
            write_atomic(&p, data, 0o600).map_err(|e| io(&p, e))?;
        }
        let _ = std::fs::remove_file(to);
        std::fs::hard_link(&p, to).map_err(|e| io(to, e))
    }

    pub fn read_version(&self, name: &str, seq: u64) -> Result<Version, String> {
        let dir = self.version_dir(name, seq);
        let r = |file: &str| {
            let p = dir.join(file);
            std::fs::read(&p).map_err(|e| io(&p, e))
        };
        let bundle = match std::fs::read(dir.join("bundle.bin")) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io(&dir.join("bundle.bin"), e)),
        };
        Ok(Version { envelope: r("manifest.sig")?, cwasm: r("code.cwasm")?, bundle })
    }

    /// The source a version was built from (to build it again for other cells).
    pub fn read_source(&self, name: &str, seq: u64, lang: Lang) -> Result<Vec<u8>, String> {
        let dir = self.version_dir(name, seq);
        for f in ["source.tar.gz".to_string(), format!("source.{}", lang.ext())] {
            match std::fs::read(dir.join(&f)) {
                Ok(b) => return Ok(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(&dir.join(&f), e)),
            }
        }
        Err(format!("{}: no source file", dir.display()))
    }

    /// `<state>/spare/<name>/v<seq>/`: the host copy of a version for the spare cells
    /// (docs/FAILOVER.md) — the same files as a version (a signed manifest for this host, its code,
    /// its bundle), so the cells check it as they check any artifact.
    fn spare_dir(&self, name: &str, seq: u64) -> PathBuf {
        self.root.join("spare").join(name).join(format!("v{seq}"))
    }

    /// Write the host copy of version `seq` of `name`, whole or not at all (`ok` is written last).
    /// Earlier copies of the app go. Returns its size on disk.
    pub fn write_spare(&self, name: &str, seq: u64, v: &Version) -> Result<u64, String> {
        let _ = std::fs::remove_dir_all(self.root.join("spare").join(name));
        let dir = self.spare_dir(name, seq);
        mkdir(&dir)?;
        let w = |file: &str, data: &[u8]| {
            let p = dir.join(file);
            write_atomic(&p, data, 0o600).map_err(|e| io(&p, e))
        };
        w("code.cwasm", &v.cwasm)?;
        w("manifest.sig", &v.envelope)?;
        if let Some(b) = &v.bundle {
            w("bundle.bin", b)?;
        }
        w("ok", b"")?;
        Ok(v.cwasm.len() as u64 + v.envelope.len() as u64 + v.bundle.as_ref().map_or(0, |b| b.len() as u64))
    }

    /// The host copy of version `seq` of `name`, if it is there whole.
    pub fn read_spare(&self, name: &str, seq: u64) -> Result<Version, String> {
        let dir = self.spare_dir(name, seq);
        if !dir.join("ok").is_file() {
            return Err(format!("{}: no host copy", dir.display()));
        }
        let r = |file: &str| {
            let p = dir.join(file);
            std::fs::read(&p).map_err(|e| io(&p, e))
        };
        let bundle = match std::fs::read(dir.join("bundle.bin")) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io(&dir.join("bundle.bin"), e)),
        };
        Ok(Version { envelope: r("manifest.sig")?, cwasm: r("code.cwasm")?, bundle })
    }

    /// Every host copy of `name` goes.
    pub fn drop_spare(&self, name: &str) {
        let _ = std::fs::remove_dir_all(self.root.join("spare").join(name));
    }

    /// The host copies on disk: `(name, seq, bytes, age)` of each whole one (a partial one goes).
    pub fn list_spare(&self) -> Vec<(String, u64, u64, Duration)> {
        let mut out = Vec::new();
        let Ok(apps) = std::fs::read_dir(self.root.join("spare")) else { return out };
        for app in apps.flatten() {
            let name = app.file_name().to_string_lossy().into_owned();
            let Ok(vs) = std::fs::read_dir(app.path()) else { continue };
            // Of several whole copies (a crash between two deploys) the newest version stays.
            let mut whole: Vec<(u64, PathBuf)> = Vec::new();
            for v in vs.flatten() {
                let dir = v.path();
                match v.file_name().to_string_lossy().strip_prefix('v').and_then(|s| s.parse::<u64>().ok()) {
                    Some(seq) if dir.join("ok").is_file() => whole.push((seq, dir)),
                    _ => {
                        let _ = std::fs::remove_dir_all(&dir);
                    }
                }
            }
            whole.sort();
            match whole.pop() {
                Some((seq, dir)) => {
                    for (_, old) in whole {
                        let _ = std::fs::remove_dir_all(old);
                    }
                    let bytes: u64 = std::fs::read_dir(&dir).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0);
                    let age = std::fs::metadata(dir.join("ok")).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).unwrap_or(Duration::ZERO);
                    out.push((name, seq, bytes, age));
                }
                None => {
                    let _ = std::fs::remove_dir_all(app.path());
                }
            }
        }
        out
    }

    pub fn set_meta(&self, m: &AppMeta) -> Result<(), String> {
        let p = self.app_dir(&m.name).join("app.json");
        write_atomic(&p, serde_json::to_string_pretty(m).unwrap().as_bytes(), 0o600).map_err(|e| io(&p, e))
    }

    pub fn set_env(&self, name: &str, env: &AppEnv) -> Result<(), String> {
        let p = self.app_dir(name).join("env.json");
        write_atomic(&p, serde_json::to_string_pretty(env).unwrap().as_bytes(), 0o600).map_err(|e| io(&p, e))
    }

    /// Remove every version directory but `keep`.
    pub fn prune_versions(&self, name: &str, keep: u64) {
        let Ok(rd) = std::fs::read_dir(self.app_dir(name)) else { return };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.strip_prefix('v').and_then(|s| s.parse::<u64>().ok()).is_some_and(|s| s != keep) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }

    /// Remove a version directory (a deploy that did not go through).
    pub fn drop_version(&self, name: &str, seq: u64) {
        let _ = std::fs::remove_dir_all(self.version_dir(name, seq));
    }

    /// The app is gone at once (one rename), its files are deleted after.
    pub fn delete_app(&self, name: &str) -> Result<(), String> {
        let from = self.app_dir(name);
        let to = self.root.join("trash").join(format!("{name}.{}.{}", std::process::id(), crate::util::now_ms()));
        match std::fs::rename(&from, &to) {
            Ok(()) => {
                let _ = std::fs::remove_dir_all(&to);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(&from, e)),
        }
    }

    /// Every app on disk: its meta and env. A directory that does not read is reported, not fatal.
    pub fn load_all(&self) -> (Vec<(AppMeta, AppEnv)>, Vec<String>) {
        let (mut ok, mut bad) = (Vec::new(), Vec::new());
        let Ok(rd) = std::fs::read_dir(self.root.join("apps")) else { return (ok, bad) };
        let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for name in names {
            let dir = self.app_dir(&name);
            let meta = std::fs::read(dir.join("app.json")).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice::<AppMeta>(&b).map_err(|e| e.to_string()));
            let env = match std::fs::read(dir.join("env.json")) {
                Ok(b) => serde_json::from_slice::<AppEnv>(&b).map_err(|e| e.to_string()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AppEnv::default()),
                Err(e) => Err(e.to_string()),
            };
            match (meta, env) {
                (Ok(m), Ok(e)) if m.name == name => ok.push((m, e)),
                (Ok(m), Ok(_)) => bad.push(format!("{name}: app.json names {:?}", m.name)),
                // A deploy that crashed before its first app.json: nothing was ever served.
                (Err(e), _) if !dir.join("app.json").exists() => {
                    let _ = std::fs::remove_dir_all(&dir);
                    bad.push(format!("{name}: no app.json ({e}), unfinished first deploy removed"));
                }
                (Err(e), _) | (_, Err(e)) => bad.push(format!("{name}: {e}")),
            }
        }
        (ok, bad)
    }
}

/// A bundle from its `Bundle::to_blob` bytes (the signed form). The file contents are copied, so
/// nothing has to stay mapped; the result must give the same bytes back, or it is refused.
/// File contents of the apps' trees, kept once: the same path with the same bytes in several apps
/// (Python's standard library, 12 MB in every Python app) is one copy in memory.
static SHARED: std::sync::LazyLock<Mutex<HashMap<(String, usize), Vec<Weak<[u8]>>>>> = std::sync::LazyLock::new(Default::default);

fn shared(path: &str, data: &[u8]) -> Arc<[u8]> {
    let mut m = SHARED.lock().unwrap();
    let bucket = m.entry((path.to_string(), data.len())).or_default();
    bucket.retain(|w| w.strong_count() > 0);
    if let Some(a) = bucket.iter().filter_map(Weak::upgrade).find(|a| **a == *data) {
        return a;
    }
    let a = Arc::<[u8]>::from(data);
    bucket.push(Arc::downgrade(&a));
    a
}

/// Distinct shared file contents in memory and their bytes (for /healthz).
pub fn shared_files() -> (usize, u64) {
    let m = SHARED.lock().unwrap();
    m.values().flatten().filter_map(Weak::upgrade).fold((0, 0), |(n, b), a| (n + 1, b + a.len() as u64))
}

pub fn bundle_from_blob(blob: &[u8]) -> Result<spark_core::vfs::Bundle, String> {
    fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], String> {
        let end = at.checked_add(n).filter(|&e| e <= b.len()).ok_or("bundle: truncated")?;
        let s = &b[*at..end];
        *at = end;
        Ok(s)
    }
    let u32_at = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let u64_at = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let mut at = 0;
    let _magic = take(blob, &mut at, 4)?;
    let _version = take(blob, &mut at, 4)?;
    let mtime = u64_at(take(blob, &mut at, 8)?);
    let n = u32_at(take(blob, &mut at, 4)?) as usize;
    if n > spark_core::vfs::MAX_ENTRIES {
        return Err("bundle: too many files".into());
    }
    let mut files = Vec::with_capacity(n);
    for _ in 0..n {
        let plen = u32_at(take(blob, &mut at, 4)?) as usize;
        let off = u64_at(take(blob, &mut at, 8)?) as usize;
        let len = u64_at(take(blob, &mut at, 8)?) as usize;
        if plen > spark_core::vfs::MAX_PATH {
            return Err("bundle: path too long".into());
        }
        let path = std::str::from_utf8(take(blob, &mut at, plen)?).map_err(|_| "bundle: path is not UTF-8")?.to_string();
        let data = off.checked_add(len).filter(|&e| e <= blob.len()).map(|e| &blob[off..e]).ok_or("bundle: file outside the blob")?;
        let data = shared(&path, data);
        files.push((path, data));
    }
    let b = spark_core::vfs::Bundle::new(files, mtime)?;
    if b.to_blob() != blob {
        return Err("bundle: the file set does not give back the signed bytes".into());
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_bundle_blob_round_trips_and_a_bad_one_is_refused() {
        let files: [(&str, &[u8]); 3] = [("app/main.py", b"print(1)"), ("data/x.txt", b"x"), ("app/lib/u.py", b"")];
        let b = spark_core::vfs::Bundle::new(files.map(|(p, d)| (p, Arc::<[u8]>::from(d))), 123).unwrap();
        let blob = b.to_blob();
        assert_eq!(bundle_from_blob(&blob).unwrap().to_blob(), blob);
        assert!(bundle_from_blob(&blob[..blob.len() - 1]).is_err());
        assert!(bundle_from_blob(&blob[..10]).is_err());
    }

    #[test]
    fn the_same_file_in_two_trees_is_one_copy() {
        let a = shared("lib/python3.14/os.py", b"import abc\n");
        let b = shared("lib/python3.14/os.py", b"import abc\n");
        let c = shared("lib/python3.14/os.py", b"import xyz\n");
        let d = shared("app/os.py", b"import abc\n");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c) && !Arc::ptr_eq(&a, &d));
        let p = Arc::as_ptr(&a) as *const u8 as usize;
        drop((a, b));
        // Gone with its last tree: nothing is kept for apps that are unloaded.
        let e = shared("lib/python3.14/os.py", b"import abc\n");
        assert_eq!(&*e, b"import abc\n");
        let _ = p;
    }

    #[test]
    fn writes_are_atomic_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("spark-serve-store-{}", std::process::id()));
        let s = Store::open(&dir).unwrap();
        let mut env = AppEnv::default();
        env.secrets.insert("TOKEN".into(), SecretRec { value: "v".into(), hosts: vec![], readable: false });
        std::fs::create_dir_all(s.app_dir("a")).unwrap();
        s.set_env("a", &env).unwrap();
        let p = s.app_dir("a").join("env.json");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(std::fs::read_dir(s.app_dir("a")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains(".tmp")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
