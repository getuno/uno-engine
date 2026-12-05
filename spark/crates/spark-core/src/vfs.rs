// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only file tree ("bundle") shipped with a Spark version (docs/S1_DESIGN.md §4): assets,
//! templates, data files, later the Python stdlib. Built once at deploy, shared by every
//! invocation of that version, exposed to WASI as the preopened directory `/`.
//!
//! No symlinks, no hard links, no writes, so a path is resolved purely lexically: `a/../b` is
//! exactly `b`. A path may not climb above the directory it is resolved against (the WASI
//! capability rule, as in cap-std), may not be absolute, and is bounded in length.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const MAX_PATH: usize = 4096;
pub const MAX_NAME: usize = 255;
pub const MAX_DEPTH: usize = 64;
pub const MAX_ENTRIES: usize = 50_000;
/// Runtime ceiling; tariffs set lower ones at deploy.
pub const MAX_BYTES: u64 = 256 << 20;

/// Index of a file or directory in the bundle; the root is 0. Stable for the bundle's lifetime.
pub type NodeId = u32;
pub const ROOT: NodeId = 0;

/// Why a path did not resolve. Mapped 1:1 to WASI errno by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    NoEnt,
    NotDir,
    /// Absolute path, or `..` above the directory the path is relative to.
    NotCapable,
    NameTooLong,
    /// NUL byte in the path.
    Inval,
    /// Not UTF-8 (bundle names always are, so nothing could match).
    IlSeq,
}

/// Contents of a bundle file: built in memory at deploy (dev gateway, tests), or borrowed from a
/// read-only region that stays mapped for the life of the runtime (seL4 cell: the deploy's bundle
/// frames, shared by every cell of the deploy and never copied into a cell's heap).
#[derive(Clone)]
pub enum FileData {
    Shared(Arc<[u8]>),
    Mapped(&'static [u8]),
}

impl core::ops::Deref for FileData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            FileData::Shared(a) => a,
            FileData::Mapped(s) => s,
        }
    }
}

impl From<Arc<[u8]>> for FileData {
    fn from(a: Arc<[u8]>) -> FileData {
        FileData::Shared(a)
    }
}

impl From<&'static [u8]> for FileData {
    fn from(s: &'static [u8]) -> FileData {
        FileData::Mapped(s)
    }
}

enum Kind {
    /// Children sorted by name.
    Dir(Vec<NodeId>),
    File(FileData),
}

struct Node {
    name: String,
    parent: NodeId,
    kind: Kind,
}

pub struct Bundle {
    nodes: Vec<Node>,
    bytes: u64,
    mtime_ns: u64,
}

impl Bundle {
    /// Just the root directory.
    pub fn empty() -> Bundle {
        Bundle { nodes: alloc::vec![Node { name: String::new(), parent: ROOT, kind: Kind::Dir(Vec::new()) }], bytes: 0, mtime_ns: 0 }
    }

    /// Build from `(path, contents)`. Paths are relative to the bundle root (one leading `/` is
    /// accepted); directories are implied. `mtime_ns` (the deploy time) is reported for every
    /// entry. Rejects `.`/`..`/empty components, duplicates, a file used as a directory, and
    /// anything over the limits above, with a message for the deploy log.
    pub fn new<I, P, D>(files: I, mtime_ns: u64) -> Result<Bundle, String>
    where
        I: IntoIterator<Item = (P, D)>,
        P: AsRef<str>,
        D: Into<FileData>,
    {
        let mut b = Bundle::empty();
        b.mtime_ns = mtime_ns;
        for (p, d) in files {
            b.add(p.as_ref(), d.into())?;
        }
        Ok(b)
    }

    fn add(&mut self, path: &str, data: FileData) -> Result<(), String> {
        let rel = path.strip_prefix('/').unwrap_or(path);
        if rel.is_empty() || rel.len() > MAX_PATH {
            return Err(format!("bundle path {path:?}: empty or longer than {MAX_PATH} bytes"));
        }
        let comps: Vec<&str> = rel.split('/').collect();
        if comps.len() > MAX_DEPTH {
            return Err(format!("bundle path {path:?}: deeper than {MAX_DEPTH} levels"));
        }
        if let Some(c) = comps.iter().find(|c| c.is_empty() || **c == "." || **c == ".." || c.contains('\0') || c.len() > MAX_NAME) {
            return Err(format!("bundle path {path:?}: bad component {c:?}"));
        }
        self.bytes += data.len() as u64;
        if self.bytes > MAX_BYTES {
            return Err(format!("bundle is larger than {} MiB", MAX_BYTES >> 20));
        }
        let mut cur = ROOT;
        for (i, name) in comps.iter().enumerate() {
            let last = i + 1 == comps.len();
            let found = match &self.nodes[cur as usize].kind {
                Kind::Dir(children) => children.binary_search_by(|&n| self.nodes[n as usize].name.as_str().cmp(name)).map(|p| children[p]),
                Kind::File(_) => return Err(format!("bundle path {path:?}: {:?} is a file", comps[..i].join("/"))),
            };
            match found {
                Ok(_) if last => return Err(format!("bundle path {path:?}: listed twice or is also a directory")),
                Ok(n) => cur = n,
                Err(pos) => {
                    if self.nodes.len() >= MAX_ENTRIES {
                        return Err(format!("bundle has more than {MAX_ENTRIES} files and directories"));
                    }
                    let id = self.nodes.len() as NodeId;
                    let kind = if last { Kind::File(data.clone()) } else { Kind::Dir(Vec::new()) };
                    self.nodes.push(Node { name: name.to_string(), parent: cur, kind });
                    if let Kind::Dir(children) = &mut self.nodes[cur as usize].kind {
                        children.insert(pos, id);
                    }
                    cur = id;
                }
            }
        }
        Ok(())
    }

    /// Resolve `path` (raw bytes from the guest) relative to directory `base`.
    pub fn resolve(&self, base: NodeId, path: &[u8]) -> Result<NodeId, FsError> {
        if path.len() > MAX_PATH {
            return Err(FsError::NameTooLong);
        }
        if path.is_empty() {
            return Err(FsError::NoEnt);
        }
        if path.contains(&0) {
            return Err(FsError::Inval);
        }
        let path = core::str::from_utf8(path).map_err(|_| FsError::IlSeq)?;
        if path.starts_with('/') {
            return Err(FsError::NotCapable);
        }
        let mut cur = base;
        let mut depth = 0usize; // levels below `base`
        // Every component, including "", "." and "..", requires the current node to be a
        // directory: this makes "file/" and "file/." fail with NotDir as in POSIX.
        for comp in path.split('/') {
            if !self.is_dir(cur) {
                return Err(FsError::NotDir);
            }
            match comp {
                "" | "." => {}
                ".." => {
                    if depth == 0 {
                        return Err(FsError::NotCapable);
                    }
                    depth -= 1;
                    cur = self.nodes[cur as usize].parent;
                }
                name if name.len() > MAX_NAME => return Err(FsError::NameTooLong),
                name => {
                    cur = self.child(cur, name).ok_or(FsError::NoEnt)?;
                    depth += 1;
                }
            }
        }
        Ok(cur)
    }

    fn child(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        match &self.nodes.get(dir as usize)?.kind {
            Kind::Dir(children) => {
                children.binary_search_by(|&n| self.nodes[n as usize].name.as_str().cmp(name)).ok().map(|p| children[p])
            }
            Kind::File(_) => None,
        }
    }

    pub fn is_dir(&self, n: NodeId) -> bool {
        matches!(self.nodes.get(n as usize).map(|x| &x.kind), Some(Kind::Dir(_)))
    }

    pub fn file(&self, n: NodeId) -> Option<&FileData> {
        match &self.nodes.get(n as usize)?.kind {
            Kind::File(d) => Some(d),
            Kind::Dir(_) => None,
        }
    }

    pub fn size(&self, n: NodeId) -> u64 {
        self.file(n).map(|d| d.len() as u64).unwrap_or(0)
    }

    pub fn parent(&self, n: NodeId) -> NodeId {
        self.nodes.get(n as usize).map(|x| x.parent).unwrap_or(ROOT)
    }

    pub fn name(&self, n: NodeId) -> &str {
        self.nodes.get(n as usize).map(|x| x.name.as_str()).unwrap_or("")
    }

    /// Children of a directory, sorted by name (empty for files).
    pub fn children(&self, n: NodeId) -> &[NodeId] {
        match self.nodes.get(n as usize).map(|x| &x.kind) {
            Some(Kind::Dir(c)) => c,
            _ => &[],
        }
    }

    /// Inode number reported to the guest (never 0).
    pub fn ino(n: NodeId) -> u64 {
        n as u64 + 1
    }

    pub fn mtime_ns(&self) -> u64 {
        self.mtime_ns
    }

    /// Total bytes of file contents.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Number of files and directories, root included.
    pub fn entries(&self) -> usize {
        self.nodes.len()
    }
}


/// Blob layout (little endian), the bundle as one artifact for the cell system (S1-D):
/// `"SPKB" | u32 version | u64 mtime_ns | u32 files | files × (u32 path_len | u64 offset | u64 len |
/// path)` followed by the contents; `offset` counts from the start of the blob.
const BLOB_MAGIC: &[u8; 4] = b"SPKB";
const BLOB_VERSION: u32 = 1;

impl Bundle {
    /// Full path of a node, `/`-separated, without a leading `/`.
    fn path(&self, mut n: NodeId) -> String {
        let mut parts = Vec::new();
        while n != ROOT {
            parts.push(self.nodes[n as usize].name.as_str());
            n = self.nodes[n as usize].parent;
        }
        parts.reverse();
        parts.join("/")
    }

    /// This (an app's) bundle with the files of `base` (its shared runtime's, docs/SHARED_RUNTIME.md)
    /// added: one tree, the same limits. A path in both is refused (the builder keeps the app's
    /// names out of the runtime's). Contents are shared, not copied.
    pub fn layered_on(mut self, base: &Bundle) -> Result<Bundle, String> {
        for n in 0..base.nodes.len() as NodeId {
            if let Some(d) = base.file(n) {
                self.add(&base.path(n), d.clone()).map_err(|e| format!("app files over the runtime's: {e}"))?;
            }
        }
        Ok(self)
    }

    /// Serialize for upload to a remote cell system (see [`Bundle::from_blob`]).
    pub fn to_blob(&self) -> Vec<u8> {
        let files: Vec<(String, &FileData)> = (0..self.nodes.len() as NodeId)
            .filter_map(|n| self.file(n).map(|d| (self.path(n), d)))
            .collect();
        let index: usize = files.iter().map(|(p, _)| 20 + p.len()).sum();
        let mut out = Vec::with_capacity(20 + index + self.bytes as usize);
        out.extend_from_slice(BLOB_MAGIC);
        out.extend_from_slice(&BLOB_VERSION.to_le_bytes());
        out.extend_from_slice(&self.mtime_ns.to_le_bytes());
        out.extend_from_slice(&(files.len() as u32).to_le_bytes());
        let mut off = (20 + index) as u64;
        for (p, d) in &files {
            out.extend_from_slice(&(p.len() as u32).to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&(d.len() as u64).to_le_bytes());
            out.extend_from_slice(p.as_bytes());
            off += d.len() as u64;
        }
        for (_, d) in &files {
            out.extend_from_slice(d);
        }
        out
    }

    /// The bundle of a blob that stays mapped read-only for the life of the runtime: file contents
    /// are borrowed, not copied. Every offset, length and path is checked (the same rules as
    /// [`Bundle::new`]); a bad blob is an error, never a panic.
    pub fn from_blob(blob: &'static [u8]) -> Result<Bundle, String> {
        Self::parse_blob(blob, FileData::Mapped)
    }

    /// The bundle of a blob that does not outlive the call: file contents are copied (once; the
    /// bundle's clones share them).
    pub fn from_blob_copied(blob: &[u8]) -> Result<Bundle, String> {
        Self::parse_blob(blob, |s| FileData::Shared(Arc::from(s)))
    }

    fn parse_blob<'a>(blob: &'a [u8], data: impl Fn(&'a [u8]) -> FileData) -> Result<Bundle, String> {
        fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], String> {
            let end = at.checked_add(n).filter(|&e| e <= b.len()).ok_or("bundle blob: truncated")?;
            let s = &b[*at..end];
            *at = end;
            Ok(s)
        }
        let u32_at = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let u64_at = |b: &[u8]| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let mut at = 0;
        if take(blob, &mut at, 4)? != BLOB_MAGIC || u32_at(take(blob, &mut at, 4)?) != BLOB_VERSION {
            return Err("bundle blob: bad magic or version".to_string());
        }
        let mtime = u64_at(take(blob, &mut at, 8)?);
        let n = u32_at(take(blob, &mut at, 4)?) as usize;
        if n > MAX_ENTRIES {
            return Err(format!("bundle blob: {n} files, more than {MAX_ENTRIES}"));
        }
        let mut files = Vec::with_capacity(n);
        for _ in 0..n {
            let plen = u32_at(take(blob, &mut at, 4)?) as usize;
            let off = u64_at(take(blob, &mut at, 8)?);
            let len = u64_at(take(blob, &mut at, 8)?);
            if plen > MAX_PATH {
                return Err("bundle blob: path too long".to_string());
            }
            let path = core::str::from_utf8(take(blob, &mut at, plen)?).map_err(|_| "bundle blob: path is not UTF-8")?;
            let end = off.checked_add(len).filter(|&e| e <= blob.len() as u64).ok_or("bundle blob: file outside the blob")?;
            files.push((path, data(&blob[off as usize..end as usize])));
        }
        Bundle::new(files, mtime)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn sample() -> Bundle {
        let files: [(&str, &[u8]); 4] =
            [("index.html", b"<h1>hi</h1>"), ("/data/hello.txt", b"hello"), ("data/sub/deep.txt", b"deep"), ("data/a b.txt", b"space")];
        Bundle::new(files.map(|(p, d)| (p, Arc::<[u8]>::from(d))), 7).unwrap()
    }

    fn get(b: &Bundle, base: NodeId, p: &str) -> Result<NodeId, FsError> {
        b.resolve(base, p.as_bytes())
    }

    #[test]
    fn build_and_lookup() {
        let b = sample();
        assert_eq!(b.entries(), 7); // root, index.html, data, hello.txt, sub, deep.txt, "a b.txt"
        assert_eq!(b.bytes(), 11 + 5 + 4 + 5);
        let hello = get(&b, ROOT, "data/hello.txt").unwrap();
        assert_eq!(&b.file(hello).unwrap()[..], b"hello");
        assert_eq!(b.name(hello), "hello.txt");
        assert!(b.is_dir(get(&b, ROOT, "data/sub").unwrap()));
        assert_eq!(get(&b, ROOT, "data/a b.txt").map(|n| b.size(n)), Ok(5));
        let data = get(&b, ROOT, "data").unwrap();
        let names: Vec<&str> = b.children(data).iter().map(|&n| b.name(n)).collect();
        assert_eq!(names, ["a b.txt", "hello.txt", "sub"]);
        assert_eq!(b.mtime_ns(), 7);
        assert_ne!(Bundle::ino(ROOT), 0);
    }

    #[test]
    fn layered_on_a_base() {
        let base = Bundle::new([("python/json/__init__.py", Arc::<[u8]>::from(&b"j"[..])), ("bundled/x.py", Arc::<[u8]>::from(&b"x"[..]))], 1).unwrap();
        let app = Bundle::new([("app/app.py", Arc::<[u8]>::from(&b"a"[..])), ("python/extra.txt", Arc::<[u8]>::from(&b"e"[..]))], 2).unwrap();
        let b = app.layered_on(&base).unwrap();
        for p in ["python/json/__init__.py", "bundled/x.py", "app/app.py", "python/extra.txt"] {
            assert!(get(&b, ROOT, p).is_ok(), "{p}");
        }
        assert_eq!(b.mtime_ns(), 2);
        let clash = Bundle::new([("bundled/x.py", Arc::<[u8]>::from(&b"y"[..]))], 2).unwrap();
        assert!(clash.layered_on(&base).is_err());
        let file_vs_dir = Bundle::new([("python", Arc::<[u8]>::from(&b"y"[..]))], 2).unwrap();
        assert!(file_vs_dir.layered_on(&base).is_err());
    }

    #[test]
    fn dots_and_slashes_resolve_lexically() {
        let b = sample();
        let hello = get(&b, ROOT, "data/hello.txt").unwrap();
        for p in ["./data/hello.txt", "data//hello.txt", "data/./hello.txt", "data/sub/../hello.txt", "data/sub/./../../data/hello.txt"] {
            assert_eq!(get(&b, ROOT, p), Ok(hello), "{p}");
        }
        assert_eq!(get(&b, ROOT, "."), Ok(ROOT));
        assert_eq!(get(&b, ROOT, "data/.."), Ok(ROOT));
        assert_eq!(get(&b, ROOT, "data/"), get(&b, ROOT, "data"));
    }

    #[test]
    fn escapes_are_refused() {
        let b = sample();
        for p in ["..", "../etc/passwd", "data/../..", "data/../../x", "./../x", "data/sub/../../../index.html"] {
            assert_eq!(get(&b, ROOT, p), Err(FsError::NotCapable), "{p}");
        }
        assert_eq!(get(&b, ROOT, "/etc/passwd"), Err(FsError::NotCapable));
        assert_eq!(get(&b, ROOT, "/"), Err(FsError::NotCapable));
        // relative to a subdirectory, ".." may not leave that subdirectory either
        let sub = get(&b, ROOT, "data/sub").unwrap();
        assert_eq!(get(&b, sub, "deep.txt").map(|n| b.size(n)), Ok(4));
        assert_eq!(get(&b, sub, "../hello.txt"), Err(FsError::NotCapable));
        assert_eq!(get(&b, sub, "x/../deep.txt"), Err(FsError::NoEnt)); // no lexical shortcut past a missing name
    }

    #[test]
    fn errors_for_bad_paths() {
        let b = sample();
        assert_eq!(get(&b, ROOT, ""), Err(FsError::NoEnt));
        assert_eq!(get(&b, ROOT, "nope"), Err(FsError::NoEnt));
        assert_eq!(get(&b, ROOT, "index.html/x"), Err(FsError::NotDir));
        assert_eq!(get(&b, ROOT, "index.html/"), Err(FsError::NotDir));
        assert_eq!(get(&b, ROOT, "index.html/."), Err(FsError::NotDir));
        assert_eq!(get(&b, ROOT, "index.html/.."), Err(FsError::NotDir));
        assert_eq!(b.resolve(ROOT, b"data/\0hello.txt"), Err(FsError::Inval));
        assert_eq!(b.resolve(ROOT, b"data/\xff"), Err(FsError::IlSeq));
        let long = "a/".repeat(MAX_PATH / 2 + 1);
        assert_eq!(get(&b, ROOT, &long), Err(FsError::NameTooLong));
        let name = "n".repeat(MAX_NAME + 1);
        assert_eq!(get(&b, ROOT, &name), Err(FsError::NameTooLong));
        // a file is not a valid base directory
        let hello = get(&b, ROOT, "data/hello.txt").unwrap();
        assert_eq!(get(&b, hello, "x"), Err(FsError::NotDir));
    }

    #[test]
    fn blob_roundtrip_and_hostile_blobs() {
        let b = sample();
        let blob: &'static [u8] = std::boxed::Box::leak(b.to_blob().into_boxed_slice());
        let c = Bundle::from_blob(blob).unwrap();
        assert_eq!((c.entries(), c.bytes(), c.mtime_ns()), (b.entries(), b.bytes(), 7));
        for p in ["index.html", "data/hello.txt", "data/sub/deep.txt", "data/a b.txt"] {
            let (x, y) = (get(&b, ROOT, p).unwrap(), get(&c, ROOT, p).unwrap());
            assert_eq!(&b.file(x).unwrap()[..], &c.file(y).unwrap()[..], "{p}");
            assert!(matches!(c.file(y), Some(FileData::Mapped(_))));
        }
        assert_eq!(Bundle::from_blob(std::boxed::Box::leak(Bundle::empty().to_blob().into_boxed_slice())).unwrap().entries(), 1);
        // every truncation and single-byte corruption is an error or a valid bundle, never a panic
        for cut in 0..blob.len() {
            let _ = Bundle::from_blob(&blob[..cut]);
        }
        for i in 0..blob.len().min(200) {
            for v in [0u8, 0x7f, 0xff] {
                let mut x = blob.to_vec();
                x[i] = v;
                let _ = Bundle::from_blob(std::boxed::Box::leak(x.into_boxed_slice()));
            }
        }
        let mut huge = blob.to_vec();
        huge[24..32].copy_from_slice(&u64::MAX.to_le_bytes()); // first file's offset
        assert!(Bundle::from_blob(std::boxed::Box::leak(huge.into_boxed_slice())).is_err());
    }

    #[test]
    fn bad_bundles_are_rejected() {
        let one = |p: &str| Bundle::new([(p, Arc::<[u8]>::from(&b"x"[..]))], 0).map(|_| ());
        for p in ["", "/", "a//b", "a/./b", "a/../b", "..", "./a", "a/", "a\0b"] {
            assert!(one(p).is_err(), "{p:?} accepted");
        }
        assert!(one(&"n".repeat(MAX_NAME + 1)).is_err());
        assert!(one("d/".repeat(MAX_DEPTH).trim_end_matches('/')).is_ok());
        assert!(one("d/".repeat(MAX_DEPTH + 1).trim_end_matches('/')).is_err());
        let two = |a: &str, b: &str| Bundle::new([(a, Arc::<[u8]>::from(&b"1"[..])), (b, Arc::from(&b"2"[..]))], 0).map(|_| ());
        assert!(two("a", "a").is_err());
        assert!(two("a", "/a").is_err());
        assert!(two("a", "a/b").is_err()); // file used as a directory
        assert!(two("a/b", "a").is_err()); // directory listed as a file
        assert!(two("a/b", "a/c").is_ok());
    }
}
