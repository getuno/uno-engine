// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The upload on disk: one file as is, or a gzip'd tar under limits. Nothing in an archive is
//! trusted: every path is checked component by component (no `..`, no absolute paths, no empty or
//! odd names), only regular files and folders are written (links, devices, FIFOs are refused, not
//! skipped), files are created fresh (`create_new`, mode 0644) so nothing written can point outside
//! the folder, and the decompressed stream is cut at the limit — a gzip bomb is never inflated in
//! full.
use crate::{BuildError, Limits, SourceKind};
use spark_core::vfs::Bundle;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// What was written.
#[derive(Debug, Default)]
pub struct Tree {
    pub files: u32,
    pub bytes: u64,
    /// Relative paths of the regular files, `/`-separated, in archive order.
    pub paths: Vec<String>,
    pub archive: bool,
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// A reader that fails once more than `left` bytes went through it.
struct Capped<R> {
    inner: R,
    left: u64,
    limit: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n as u64 > self.left {
            return Err(std::io::Error::other(format!("the archive unpacks to more than {} MiB", self.limit >> 20)));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

fn src_err(m: impl Into<String>) -> BuildError {
    BuildError::Source(m.into())
}

/// A relative path from an archive, made safe, or why not.
fn clean(raw: &[u8], max_depth: u32) -> Result<Option<Vec<String>>, String> {
    let s = std::str::from_utf8(raw).map_err(|_| "a file name in the archive is not UTF-8".to_string())?;
    let shown: String = s.chars().take(120).collect();
    if s.starts_with('/') {
        return Err(format!("{shown:?}: absolute paths are not allowed in the archive"));
    }
    let mut parts = Vec::new();
    for c in Path::new(s).components() {
        match c {
            Component::Normal(n) => {
                let n = n.to_str().unwrap_or_default();
                if n.len() > 255 || n.chars().any(|ch| ch.is_control() || ch == '\\') {
                    return Err(format!("{shown:?}: bad file name"));
                }
                parts.push(n.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(format!("{shown:?}: `..` is not allowed in the archive (it would point outside the folder)")),
            Component::RootDir | Component::Prefix(_) => return Err(format!("{shown:?}: absolute paths are not allowed in the archive")),
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if parts.len() > max_depth as usize {
        return Err(format!("{shown:?}: deeper than {max_depth} folders"));
    }
    Ok(Some(parts))
}

/// Writes the upload into `dst` (created, must not exist).
pub fn unpack(source: &[u8], kind: SourceKind, file_name: Option<&str>, dst: &Path, l: &Limits) -> Result<Tree, BuildError> {
    if source.is_empty() {
        return Err(src_err("the upload is empty"));
    }
    if source.len() as u64 > l.max_source_bytes {
        return Err(src_err(format!("the upload is {} KiB, the limit is {} MiB", source.len() >> 10, l.max_source_bytes >> 20)));
    }
    std::fs::create_dir(dst).map_err(|e| BuildError::Internal(format!("{}: {e}", dst.display())))?;
    if !source.starts_with(&GZIP_MAGIC) {
        let name = file_name.map(|n| n.rsplit('/').next().unwrap_or(n)).filter(|n| plain_name(n, kind)).unwrap_or(kind.default_file());
        write_new(&dst.join(name), source)?;
        return Ok(Tree { files: 1, bytes: source.len() as u64, paths: vec![name.to_string()], archive: false });
    }
    let gz = flate2::read::GzDecoder::new(source);
    let capped = Capped { inner: gz, left: l.max_unpacked_bytes + (l.max_files as u64 + 2) * 1024, limit: l.max_unpacked_bytes };
    let mut ar = tar::Archive::new(capped);
    let mut tree = Tree { archive: true, ..Tree::default() };
    let mut entries = ar.entries().map_err(|e| src_err(format!("not a .tar.gz: {e}")))?;
    let mut count = 0u32;
    let mut root: Option<Option<String>> = None;
    let mut staged: Vec<(Vec<String>, bool)> = Vec::new();
    let tmp = dst.join(".unpack");
    std::fs::create_dir(&tmp).map_err(|e| BuildError::Internal(format!("{}: {e}", tmp.display())))?;
    while let Some(e) = entries.next() {
        let mut e = e.map_err(|e| src_err(format!("the archive is damaged: {e}")))?;
        count += 1;
        if count > l.max_files {
            return Err(src_err(format!("the archive has more than {} entries", l.max_files)));
        }
        let ty = e.header().entry_type();
        let path = e.path_bytes().into_owned();
        let Some(parts) = clean(&path, l.max_depth).map_err(src_err)? else { continue };
        // macOS tar puts AppleDouble files (`._name`) next to every file: noise, not code.
        if parts.last().is_some_and(|n| n.starts_with("._")) || parts.first().is_some_and(|n| n == "__MACOSX") {
            continue;
        }
        use tar::EntryType as T;
        match ty {
            T::Directory => staged.push((parts, true)),
            T::Regular | T::Continuous => {
                let size = e.header().size().map_err(|e| src_err(format!("the archive is damaged: {e}")))?;
                tree.bytes += size;
                if tree.bytes > l.max_unpacked_bytes {
                    return Err(src_err(format!("the archive unpacks to more than {} MiB", l.max_unpacked_bytes >> 20)));
                }
                let rel = parts.join("/");
                let at = tmp.join(&rel);
                if let Some(p) = at.parent() {
                    mkdirs(&tmp, p)?;
                }
                let mut f = open_new(&at).map_err(|_| src_err(format!("{rel:?} is in the archive twice, or is both a file and a folder")))?;
                let mut left = size;
                let mut buf = [0u8; 65536];
                while left > 0 {
                    let n = e.read(&mut buf[..left.min(65536) as usize]).map_err(|e| src_err(format!("the archive is damaged: {e}")))?;
                    if n == 0 {
                        return Err(src_err("the archive is truncated"));
                    }
                    f.write_all(&buf[..n]).map_err(|e| BuildError::Internal(format!("{}: {e}", at.display())))?;
                    left -= n as u64;
                }
                tree.files += 1;
                tree.paths.push(rel);
                staged.push((parts, false));
            }
            T::XGlobalHeader | T::XHeader | T::GNULongName | T::GNULongLink => continue,
            T::Symlink | T::Link => return Err(src_err(format!("{:?}: links are not allowed in the archive; put the file itself", parts.join("/")))),
            _ => return Err(src_err(format!("{:?}: only files and folders are allowed in the archive", parts.join("/")))),
        }
        // One folder holding everything (`tar czf app.tgz app/`): its contents are the root.
        let first = staged.last().map(|(p, dir)| if p.len() > 1 || *dir { Some(p[0].clone()) } else { None }).unwrap_or(None);
        root = Some(match root {
            None => first,
            Some(r) if r == first => r,
            Some(_) => None,
        });
    }
    if tree.files == 0 {
        return Err(src_err("the archive has no files"));
    }
    // Lift the single top folder, then move everything into `dst`.
    let from = match root.flatten() {
        Some(top) if tmp.join(&top).is_dir() => {
            tree.paths = tree.paths.iter().map(|p| p.strip_prefix(&format!("{top}/")).unwrap_or(p).to_string()).collect();
            tmp.join(top)
        }
        _ => tmp.clone(),
    };
    for e in std::fs::read_dir(&from).map_err(|e| BuildError::Internal(e.to_string()))? {
        let e = e.map_err(|e| BuildError::Internal(e.to_string()))?;
        std::fs::rename(e.path(), dst.join(e.file_name())).map_err(|e| BuildError::Internal(e.to_string()))?;
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(tree)
}

fn plain_name(n: &str, kind: SourceKind) -> bool {
    let ext_ok = match kind {
        SourceKind::Js => n.ends_with(".js") || n.ends_with(".mjs"),
        SourceKind::Python => n.strip_suffix(".py").is_some_and(|m| is_module(m)),
        SourceKind::Wasm => n.ends_with(".wasm"),
    };
    ext_ok && n.len() <= 100 && !n.starts_with('.') && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// A Python module name `tools/py/build.py` accepts.
pub fn is_module(m: &str) -> bool {
    let mut c = m.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') && !matches!(m, "spark" | "spark_main" | "wit_world")
}

fn open_new(p: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(p)
}

fn write_new(p: &Path, data: &[u8]) -> Result<(), BuildError> {
    open_new(p).and_then(|mut f| f.write_all(data)).map_err(|e| BuildError::Internal(format!("{}: {e}", p.display())))
}

/// `create_dir_all` that refuses to go through anything but a real folder under `base`.
fn mkdirs(base: &Path, p: &Path) -> Result<(), BuildError> {
    let rel = p.strip_prefix(base).map_err(|_| BuildError::Internal(format!("{} outside {}", p.display(), base.display())))?;
    let mut cur = base.to_path_buf();
    for c in rel.components() {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(src_err(format!("{:?} is both a file and a folder in the archive", rel.display().to_string()))),
            Err(_) => std::fs::create_dir(&cur).map_err(|e| BuildError::Internal(format!("{}: {e}", cur.display())))?,
        }
    }
    Ok(())
}

/// The entry file in the unpacked source.
pub fn find_entry(src: &Path, tree: &Tree, kind: SourceKind, entry: Option<&str>) -> Result<PathBuf, BuildError> {
    if !tree.archive {
        return Ok(src.join(&tree.paths[0]));
    }
    let has = |p: &str| tree.paths.iter().any(|q| q == p);
    let chosen = match entry {
        Some(e) => {
            let parts = clean(e.as_bytes(), 64).map_err(src_err)?.ok_or_else(|| src_err("the entry file name is empty"))?;
            let e = parts.join("/");
            if !has(&e) {
                return Err(src_err(format!("the entry file {e:?} is not in the archive")));
            }
            e
        }
        None => {
            let candidates: &[&str] = match kind {
                SourceKind::Js => &["index.js", "app.js", "main.js", "worker.js", "index.mjs", "src/index.js"],
                SourceKind::Python => &["main.py", "app.py"],
                SourceKind::Wasm => &[],
            };
            match candidates.iter().find(|c| has(c)) {
                Some(c) => c.to_string(),
                None if kind == SourceKind::Wasm => {
                    let top: Vec<&String> = tree.paths.iter().filter(|p| !p.contains('/') && p.ends_with(".wasm")).collect();
                    match top.as_slice() {
                        [one] => one.to_string(),
                        [] => return Err(src_err("no .wasm file at the top of the archive")),
                        _ => return Err(src_err("more than one .wasm file at the top of the archive: name the entry")),
                    }
                }
                None => return Err(src_err(format!("no entry file: put one of {} at the top of the archive, or name the entry", candidates.join(", ")))),
            }
        }
    };
    let ok = match kind {
        SourceKind::Js => chosen.ends_with(".js") || chosen.ends_with(".mjs"),
        SourceKind::Python => chosen.rsplit('/').next().and_then(|n| n.strip_suffix(".py")).is_some_and(is_module),
        SourceKind::Wasm => chosen.ends_with(".wasm"),
    };
    if !ok {
        return Err(src_err(format!("{chosen:?} is not a {} entry file{}", kind.as_str(), if kind == SourceKind::Python { " (a module name: letters, digits, `_`; not `spark`)" } else { "" })));
    }
    if chosen.starts_with("files/") {
        return Err(src_err("the entry file cannot be inside files/ (that folder is the app's read-only data)"));
    }
    Ok(src.join(chosen))
}

/// The version's read-only file tree from a folder the builder made (Python's bundle, an
/// archive's `files/`). Links and special files are refused; the deploy time is the mtime.
pub fn bundle_from_dir(root: &Path) -> Result<Bundle, BuildError> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    bundle_from_dir_at(root, now)
}

/// [`bundle_from_dir`] with every file's mtime `mtime_ns` (a shared runtime's base bundle: the
/// same files give the same blob).
pub fn bundle_from_dir_at(root: &Path, mtime_ns: u64) -> Result<Bundle, BuildError> {
    fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, Arc<[u8]>)>, bytes: &mut u64) -> Result<(), BuildError> {
        let mut entries: Vec<_> = std::fs::read_dir(dir).and_then(|d| d.collect::<Result<Vec<_>, _>>()).map_err(|e| BuildError::Internal(format!("{}: {e}", dir.display())))?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().into_string().map_err(|n| src_err(format!("{n:?}: file names must be UTF-8")))?;
            let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let meta = std::fs::symlink_metadata(e.path()).map_err(|e| BuildError::Internal(e.to_string()))?;
            if meta.is_dir() {
                walk(&e.path(), &path, out, bytes)?;
            } else if meta.is_file() {
                *bytes += meta.len();
                if *bytes > spark_core::vfs::MAX_BYTES {
                    return Err(BuildError::Limit(format!("the app's files are larger than {} MiB", spark_core::vfs::MAX_BYTES >> 20)));
                }
                out.push((path, Arc::from(std::fs::read(e.path()).map_err(|e| BuildError::Internal(e.to_string()))?)));
            } else {
                return Err(src_err(format!("{path}: links and special files are not allowed in the app's files")));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, "", &mut files, &mut 0)?;
    Bundle::new(files, mtime_ns).map_err(|e| src_err(format!("the app's files: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tgz(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, ty, data) in entries {
            let mut h = tar::Header::new_gnu();
            // Write the name raw: tar::Builder refuses `..` itself, an attacker's tool does not.
            let name = &mut h.as_old_mut().name;
            name[..path.len()].copy_from_slice(path.as_bytes());
            h.set_entry_type(*ty);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            if *ty == tar::EntryType::Symlink {
                h.set_size(0);
                h.as_old_mut().linkname[..11].copy_from_slice(b"/etc/passwd");
            }
            h.set_cksum();
            b.append(&h, if *ty == tar::EntryType::Symlink { &[][..] } else { *data }).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sb-unpack-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    use tar::EntryType as T;

    #[test]
    fn a_single_file_keeps_a_safe_name_only() {
        let l = Limits::default();
        let d = dir("single");
        let t = unpack(b"export default {}", SourceKind::Js, Some("../../bot.js"), &d, &l).unwrap();
        assert_eq!(t.paths, ["bot.js"]);
        let d2 = dir("single2");
        let t = unpack(b"x = 1", SourceKind::Python, Some("my-app.py"), &d2, &l).unwrap();
        assert_eq!(t.paths, ["app.py"], "not a module name: the default");
        let _ = (std::fs::remove_dir_all(d), std::fs::remove_dir_all(d2));
    }

    #[test]
    fn an_archive_with_one_top_folder_is_lifted() {
        let d = dir("lift");
        let a = tgz(&[("app/", T::Directory, b""), ("app/index.js", T::Regular, b"x"), ("app/files/a.txt", T::Regular, b"a")]);
        let t = unpack(&a, SourceKind::Js, None, &d, &Limits::default()).unwrap();
        assert_eq!(t.paths, ["index.js", "files/a.txt"]);
        assert!(d.join("index.js").is_file() && d.join("files/a.txt").is_file());
        assert_eq!(find_entry(&d, &t, SourceKind::Js, None).unwrap(), d.join("index.js"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn parent_dir_absolute_and_links_are_refused() {
        let l = Limits::default();
        for (name, a) in [
            ("dotdot", tgz(&[("index.js", T::Regular, b"x"), ("../evil.js", T::Regular, b"x")])),
            ("deep-dotdot", tgz(&[("a/../../evil.js", T::Regular, b"x")])),
            ("abs", tgz(&[("/tmp/evil.js", T::Regular, b"x")])),
            ("symlink", tgz(&[("index.js", T::Symlink, b"")])),
            ("fifo", tgz(&[("index.js", T::Fifo, b"")])),
        ] {
            let d = dir(name);
            let r = unpack(&a, SourceKind::Js, None, &d, &l);
            assert!(matches!(r, Err(BuildError::Source(_))), "{name}: {r:?}");
            assert!(!d.parent().unwrap().join("evil.js").exists());
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn a_gzip_bomb_stops_at_the_limit() {
        // 200 MiB of zeros in one file compresses to ~200 KiB.
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best()));
        let mut h = tar::Header::new_gnu();
        h.set_path("index.js").unwrap();
        h.set_size(200 << 20);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, std::io::repeat(0).take(200 << 20)).unwrap();
        let a = b.into_inner().unwrap().finish().unwrap();
        assert!(a.len() < 1 << 20);
        let d = dir("bomb");
        let r = unpack(&a, SourceKind::Js, None, &d, &Limits::default());
        assert!(matches!(&r, Err(BuildError::Source(m)) if m.contains("more than 50 MiB")), "{r:?}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn too_many_files_and_too_large_uploads_are_refused() {
        let l = Limits { max_files: 3, max_source_bytes: 1000, ..Limits::default() };
        let names: Vec<String> = (0..5).map(|i| format!("f{i}.js")).collect();
        let a = tgz(&names.iter().map(|n| (n.as_str(), T::Regular, &b"x"[..])).collect::<Vec<_>>());
        let d = dir("many");
        assert!(matches!(unpack(&a, SourceKind::Js, None, &d, &l), Err(BuildError::Source(m)) if m.contains("more than 3 entries")));
        let d2 = dir("big");
        assert!(matches!(unpack(&[b'a'; 2000], SourceKind::Js, None, &d2, &l), Err(BuildError::Source(m)) if m.contains("limit is")));
        let _ = (std::fs::remove_dir_all(d), std::fs::remove_dir_all(d2));
    }

    #[test]
    fn entry_rules() {
        let l = Limits::default();
        let d = dir("entry");
        let a = tgz(&[("main.py", T::Regular, b"x"), ("lib/util.py", T::Regular, b"y")]);
        let t = unpack(&a, SourceKind::Python, None, &d, &l).unwrap();
        assert_eq!(find_entry(&d, &t, SourceKind::Python, None).unwrap(), d.join("main.py"));
        assert_eq!(find_entry(&d, &t, SourceKind::Python, Some("lib/util.py")).unwrap(), d.join("lib/util.py"));
        assert!(find_entry(&d, &t, SourceKind::Python, Some("nope.py")).is_err());
        assert!(find_entry(&d, &t, SourceKind::Js, None).is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
