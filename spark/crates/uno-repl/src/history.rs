// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The keeper's history of every space (docs/M6.md): the journal entries of a space, from
//! genesis, as their own hash chain, folded out of the copy into an archive of immutable objects.
//!
//! The copy ([`crate::copy`]) holds what the node sent: one record per commit — the guardian's
//! batch (`uno_guardian_core::batch`: the entry `put s/S/j/{pos}`, the rows, the retry id, the
//! head) — and, after a re-seed, a snapshot of the node's store (the entries of each space's
//! window under the same keys). The node keeps only a window of each journal (docs/M6_LITE.md),
//! and a re-seed replaces the copy: without this module the entries before the window survive
//! only until the next re-seed. [`History`] takes every entry it is shown and keeps it:
//!
//! ```text
//! name    <space>/<line:04>.<first:016>-<last:016>.uh
//! object  "UNOH" · ver u8 (= 1) · flags u8 (0) · space_len u16 · space · line u32 · first u64
//!         · count u32 · prev [32]                 the hash the first entry continues
//!         · (len u32 · hash [32] · entry) × count the canonical JSON the node stored
//!         · crc32 u32                             IEEE, over everything before it
//! ```
//!
//! An object is a run: consecutive positions, each entry's `prev` the hash of the one before it,
//! each `hash` the hash of its content — checked before an entry is taken ([`History::entry`])
//! and again by [`verify`]. Runs of one line whose positions do not touch are a **gap** (the
//! keeper never received the entries between). An entry that contradicts one already held (the
//! same position with another hash, or a `prev` that is not the hash held before it) starts a new
//! **line** at its position: a fork; the old line stays as it is. A position belongs to the
//! highest line that starts at or before it.
//!
//! Taking an entry twice changes nothing, so folding is safe to repeat and to interrupt. The
//! copy is only read.

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{format, vec};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Value, json};
use uno_guardian_core::store::Write;

use crate::chain::Lsn;
use crate::copy;
use crate::sign::{hex, unhex};

pub type H32 = [u8; 32];

const MAGIC: &[u8; 4] = b"UNOH";
const VERSION: u8 = 1;
/// An object is closed at this many entries …
pub const SEAL_ENTRIES: usize = 4096;
/// … or once it holds this many bytes of them (one larger entry is an object of its own).
pub const SEAL_BYTES: usize = 4 << 20;
/// A newest object below both of these is replaced by one that also holds what came after it.
pub const MERGE_ENTRIES: usize = 1024;
pub const MERGE_BYTES: usize = 1 << 20;
/// Entries waiting to be written, over all spaces, before [`History`] writes them out.
const PENDING_BYTES: usize = 32 << 20;
/// [`fold_copy`] writes its state after this many bytes of records.
const STATE_EVERY: usize = 64 << 20;
/// Notes kept in a [`Report`] (the counters go on).
const NOTES: usize = 64;

/// Where the objects live: named, immutable once put, replaced only by [`Archive::delete`] of an
/// object another one contains. A local directory here ([`DirArchive`]); an object store (R2)
/// is these four calls.
pub trait Archive: Send + Sync {
    /// Stores `bytes` under `name`, whole or not at all; durable when it returns.
    fn put(&self, name: &str, bytes: &[u8]) -> io::Result<()>;
    fn get(&self, name: &str) -> io::Result<Option<Vec<u8>>>;
    /// The names that start with `prefix`, sorted.
    fn list(&self, prefix: &str) -> io::Result<Vec<String>>;
    fn delete(&self, name: &str) -> io::Result<()>;
}

/// A limit on what the archive may take ([`crate::recv::Config::max_bytes`]).
pub trait Budget: Send + Sync {
    /// May `bytes` more be written? Counts them if so.
    fn take(&self, bytes: u64) -> bool;
    /// `bytes` were removed.
    fn give(&self, bytes: u64);
}

/// `<space>/<file>` and nothing that leaves the root.
fn safe_name(name: &str) -> io::Result<(&str, &str)> {
    match name.split_once('/') {
        Some((d, f)) if uno_space::valid_space(d) && !f.is_empty() && !f.starts_with('.') && f.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-') => Ok((d, f)),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not an object name: {name:?}"))),
    }
}

/// The archive in a local directory: `<root>/<space>/<object>`, directories 0700, files 0600,
/// written under a temporary name and renamed, the directory synced.
pub struct DirArchive {
    root: PathBuf,
}

impl DirArchive {
    pub fn new(root: impl Into<PathBuf>) -> DirArchive {
        DirArchive { root: root.into() }
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn private_dir(p: &Path) -> io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Writes `path` whole or not at all (temporary name, fsync, rename, directory fsync), 0600.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".tmp-{}-{}", std::process::id(), path.file_name().and_then(|n| n.to_str()).unwrap_or("x")));
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let r = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        sync_dir(dir)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl Archive for DirArchive {
    fn put(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let (d, f) = safe_name(name)?;
        let dir = self.root.join(d);
        if !dir.is_dir() {
            private_dir(&self.root)?;
            private_dir(&dir)?;
            sync_dir(&self.root)?;
        }
        write_atomic(&dir.join(f), bytes)
    }

    fn get(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let (d, f) = safe_name(name)?;
        match std::fs::read(self.root.join(d).join(f)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let (dir_prefix, file_prefix) = prefix.split_once('/').map(|(d, f)| (d, Some(f))).unwrap_or((prefix, None));
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&self.root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for e in rd {
            let e = e?;
            let d = e.file_name().to_string_lossy().into_owned();
            let wanted = match file_prefix {
                Some(_) => d == dir_prefix,
                None => d.starts_with(dir_prefix),
            };
            if !wanted || !uno_space::valid_space(&d) || !e.file_type()?.is_dir() {
                continue;
            }
            for f in std::fs::read_dir(e.path())? {
                let f = f?.file_name().to_string_lossy().into_owned();
                if !f.starts_with('.') && f.starts_with(file_prefix.unwrap_or("")) {
                    out.push(format!("{d}/{f}"));
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        let (d, f) = safe_name(name)?;
        let dir = self.root.join(d);
        match std::fs::remove_file(dir.join(f)) {
            Ok(()) => sync_dir(&dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// An archive in memory over another one (or over nothing): what is put or deleted stays here,
/// the rest is read from below. The readers fold the copy's newest records into one of these
/// ([`view`]), so `log` and `verify` see them without anything being written; the tests use it
/// as an archive of its own.
pub struct Overlay<'a> {
    below: Option<&'a dyn Archive>,
    put: Mutex<BTreeMap<String, Vec<u8>>>,
    gone: Mutex<BTreeSet<String>>,
}

impl<'a> Overlay<'a> {
    pub fn over(below: &'a dyn Archive) -> Overlay<'a> {
        Overlay { below: Some(below), put: Mutex::default(), gone: Mutex::default() }
    }
    pub fn empty() -> Overlay<'static> {
        Overlay { below: None, put: Mutex::default(), gone: Mutex::default() }
    }
}

impl Archive for Overlay<'_> {
    fn put(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        safe_name(name)?;
        self.gone.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
        self.put.lock().unwrap_or_else(|e| e.into_inner()).insert(name.into(), bytes.to_vec());
        Ok(())
    }
    fn get(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        if let Some(b) = self.put.lock().unwrap_or_else(|e| e.into_inner()).get(name) {
            return Ok(Some(b.clone()));
        }
        if self.gone.lock().unwrap_or_else(|e| e.into_inner()).contains(name) {
            return Ok(None);
        }
        match self.below {
            Some(b) => b.get(name),
            None => Ok(None),
        }
    }
    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let mut all: BTreeSet<String> = match self.below {
            Some(b) => b.list(prefix)?.into_iter().collect(),
            None => BTreeSet::new(),
        };
        for n in self.gone.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            all.remove(n);
        }
        for n in self.put.lock().unwrap_or_else(|e| e.into_inner()).keys().filter(|n| n.starts_with(prefix)) {
            all.insert(n.clone());
        }
        Ok(all.into_iter().collect())
    }
    fn delete(&self, name: &str) -> io::Result<()> {
        self.put.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
        self.gone.lock().unwrap_or_else(|e| e.into_inner()).insert(name.into());
        Ok(())
    }
}

/// An object by its name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjRef {
    pub line: u32,
    pub first: u64,
    pub last: u64,
    pub name: String,
}

pub fn object_name(space: &str, line: u32, first: u64, last: u64) -> String {
    format!("{space}/{line:04}.{first:016}-{last:016}.uh")
}

/// `<space>/<line>.<first>-<last>.uh` → the space and the reference.
pub fn parse_name(name: &str) -> Option<(&str, ObjRef)> {
    let (space, file) = name.split_once('/')?;
    let (line, range) = file.strip_suffix(".uh")?.split_once('.')?;
    let (first, last) = range.split_once('-')?;
    let digits = |s: &str, n: usize| s.len() >= n && s.bytes().all(|c| c.is_ascii_digit());
    if !uno_space::valid_space(space) || !digits(line, 4) || !digits(first, 16) || !digits(last, 16) {
        return None;
    }
    let (line, first, last) = (line.parse().ok()?, first.parse().ok()?, last.parse::<u64>().ok()?);
    (last >= first && last - first < u32::MAX as u64).then(|| (space, ObjRef { line, first, last, name: name.into() }))
}

/// A run of entries of one space, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub space: String,
    pub line: u32,
    pub first: u64,
    /// The hash the first entry continues (its `prev`).
    pub prev: H32,
    /// `(hash, canonical JSON)` of each entry, positions `first`, `first + 1`, …
    pub entries: Vec<(H32, Vec<u8>)>,
}

impl Object {
    pub fn last(&self) -> u64 {
        self.first + self.entries.len().saturating_sub(1) as u64
    }
    pub fn name(&self) -> String {
        object_name(&self.space, self.line, self.first, self.last())
    }
    fn body_len(&self) -> usize {
        self.entries.iter().map(|(_, e)| 36 + e.len()).sum()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.space.len() + self.body_len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(0);
        out.extend_from_slice(&(self.space.len() as u16).to_le_bytes());
        out.extend_from_slice(self.space.as_bytes());
        out.extend_from_slice(&self.line.to_le_bytes());
        out.extend_from_slice(&self.first.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.prev);
        for (h, e) in &self.entries {
            out.extend_from_slice(&(e.len() as u32).to_le_bytes());
            out.extend_from_slice(h);
            out.extend_from_slice(e);
        }
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decodes an object: the CRC, the lengths, nothing left over. The entries themselves are
    /// [`verify`]'s to check.
    pub fn decode(bytes: &[u8]) -> Result<Object, &'static str> {
        if bytes.len() < 4 {
            return Err("truncated object");
        }
        let (body, crc) = bytes.split_at(bytes.len() - 4);
        if crc32fast::hash(body) != u32::from_le_bytes(crc.try_into().unwrap()) {
            return Err("bad crc");
        }
        let mut r = Bytes(body);
        if r.take(4)? != MAGIC {
            return Err("not a history object (magic)");
        }
        if r.take(1)?[0] != VERSION {
            return Err("unknown history object version");
        }
        r.take(1)?;
        let n = u16::from_le_bytes(r.arr()?) as usize;
        let space = core::str::from_utf8(r.take(n)?).map_err(|_| "space is not UTF-8")?.to_string();
        if !uno_space::valid_space(&space) {
            return Err("bad space name");
        }
        let line = u32::from_le_bytes(r.arr()?);
        let first = u64::from_le_bytes(r.arr()?);
        let count = u32::from_le_bytes(r.arr()?) as usize;
        let prev: H32 = r.arr()?;
        if count == 0 || count > r.0.len() / 36 + 1 || first.checked_add(count as u64).is_none() {
            return Err("bad entry count");
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let len = u32::from_le_bytes(r.arr()?) as usize;
            let h: H32 = r.arr()?;
            entries.push((h, r.take(len)?.to_vec()));
        }
        if !r.0.is_empty() {
            return Err("trailing bytes after the object");
        }
        Ok(Object { space, line, first, prev, entries })
    }
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.0.len() < n {
            return Err("truncated object");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        self.take(N)?.try_into().map_err(|_| "truncated object")
    }
}

/// 64 lower- or upper-case hex digits.
fn hex32(s: &str) -> Option<H32> {
    (s.len() == 64).then(|| unhex::<32>(s)).flatten()
}

/// What the chain needs of an entry, once its own hash is known to be right.
#[derive(Clone, Copy, Debug)]
struct Link {
    pos: u64,
    prev: H32,
    hash: H32,
}

/// Parses an entry and recomputes its hash: `None` unless it is an entry whose `hash` is the
/// hash of its content.
fn link_of(bytes: &[u8]) -> Option<Link> {
    let e: uno_space::Entry = serde_json::from_slice(bytes).ok()?;
    if e.compute_hash() != e.hash {
        return None;
    }
    Some(Link { pos: e.pos, prev: hex32(&e.prev)?, hash: hex32(&e.hash)? })
}

/// `s/<space>/j/<pos:016>` → the space and the position.
fn entry_key(key: &str) -> Option<(&str, u64)> {
    let (space, rest) = key.strip_prefix("s/")?.split_once('/')?;
    let pos = rest.strip_prefix("j/")?;
    (pos.len() == 16 && pos.bytes().all(|c| c.is_ascii_digit()) && uno_space::valid_space(space)).then(|| pos.parse().ok()).flatten().map(|p| (space, p))
}

/// What a fold did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Copy records read.
    pub records: u64,
    /// Entries added to the history.
    pub entries: u64,
    /// Entries seen that the history already held (the same hash at the same position).
    pub known: u64,
    /// Batches or entries that could not be read as such (their positions, if any, show up as
    /// gaps): not the guardian's batch format, not an entry, or its hash is not its content's.
    pub unreadable: u64,
    /// Runs that start past the end of what was held: entries the keeper never received.
    pub gaps: u64,
    /// Runs that contradict what was held: a new line each.
    pub forks: u64,
    /// Objects of the archive that could not be read back and were set aside (`*.bad`).
    pub damaged: u64,
    /// Spaces whose history starts after their genesis.
    pub late: u64,
    /// Objects written, their bytes; bytes of the objects they replaced.
    pub objects: u64,
    pub bytes: u64,
    pub freed: u64,
    /// The gaps, forks and late starts in words (the first [`NOTES`] of them).
    pub notes: Vec<String>,
}

impl Report {
    fn note(&mut self, s: String) {
        if self.notes.len() < NOTES {
            self.notes.push(s);
        }
    }
    pub fn add(&mut self, o: Report) {
        self.records += o.records;
        self.entries += o.entries;
        self.known += o.known;
        self.unreadable += o.unreadable;
        self.gaps += o.gaps;
        self.forks += o.forks;
        self.damaged += o.damaged;
        self.late += o.late;
        self.objects += o.objects;
        self.bytes += o.bytes;
        self.freed += o.freed;
        for n in o.notes {
            self.note(n);
        }
    }
}

/// Entries of one run not written yet.
struct Pending {
    line: u32,
    first: u64,
    prev: H32,
    entries: Vec<(H32, Vec<u8>)>,
    /// The first position this run may not take without looking: another object of its line,
    /// or a higher line, starts there.
    until: u64,
}

impl Pending {
    fn next(&self) -> u64 {
        self.first + self.entries.len() as u64
    }
    fn tip(&self) -> H32 {
        self.entries.last().map(|e| e.0).unwrap_or(self.prev)
    }
}

#[derive(Default)]
struct SpaceState {
    /// The objects of the space, sorted by `(line, first)`.
    objs: Vec<ObjRef>,
    pending: Option<Pending>,
    /// The hashes of the objects read back last (at most [`CACHED`]).
    cache: Vec<Cached>,
}

/// An object's chain without its entries.
struct Cached {
    name: String,
    first: u64,
    hashes: Vec<H32>,
}

const CACHED: usize = 4;
/// … and over all the spaces of one fold: past it every space's are dropped (a fold that touches
/// thousands of spaces must not keep a chain of each in memory).
const CACHED_TOTAL: usize = 64;

impl SpaceState {
    /// Where each line starts (line 0: at 0, whatever it holds).
    fn starts(&self) -> BTreeMap<u32, u64> {
        let mut m: BTreeMap<u32, u64> = BTreeMap::new();
        m.insert(0, 0);
        for (line, first) in self.objs.iter().map(|o| (o.line, o.first)).chain(self.pending.iter().map(|p| (p.line, p.first))) {
            if line > 0 {
                let s = m.entry(line).or_insert(first);
                *s = (*s).min(first);
            }
        }
        m
    }
    /// The line a position belongs to: the highest one that starts at or before it.
    fn line_for(&self, pos: u64) -> u32 {
        self.starts().into_iter().filter(|(_, s)| *s <= pos).map(|(l, _)| l).max().unwrap_or(0)
    }
    fn max_line(&self) -> u32 {
        self.starts().keys().next_back().copied().unwrap_or(0)
    }
    /// The last position of the newest line, if the space holds anything.
    fn end(&self) -> Option<u64> {
        let line = self.max_line();
        let objs = self.objs.iter().filter(|o| o.line == line).map(|o| o.last);
        let pend = self.pending.iter().filter(|p| p.line == line && !p.entries.is_empty()).map(|p| p.next() - 1);
        objs.chain(pend).max()
    }
    /// The first position after `pos` a run of `line` may not take without looking.
    fn until(&self, line: u32, pos: u64) -> u64 {
        let same = self.objs.iter().filter(|o| o.line == line && o.first > pos).map(|o| o.first);
        let higher = self.starts().into_iter().filter(|(l, s)| *l > line && *s > pos).map(|(_, s)| s);
        same.chain(higher).min().unwrap_or(u64::MAX)
    }
}

/// The objects of `space` in `archive`, sorted by `(line, first)`, without the ones another
/// object of the same line contains (left by a replace cut short); those are returned apart.
fn listing(archive: &dyn Archive, space: &str) -> io::Result<(Vec<ObjRef>, Vec<ObjRef>)> {
    let mut all: Vec<ObjRef> = archive.list(&format!("{space}/"))?.iter().filter_map(|n| parse_name(n)).filter(|(s, _)| *s == space).map(|(_, r)| r).collect();
    // Within a line: by first, the longer one first, so a contained object follows its container.
    all.sort_by(|a, b| (a.line, a.first, core::cmp::Reverse(a.last)).cmp(&(b.line, b.first, core::cmp::Reverse(b.last))));
    let (mut keep, mut contained): (Vec<ObjRef>, Vec<ObjRef>) = (Vec::new(), Vec::new());
    for o in all {
        match keep.last() {
            Some(k) if k.line == o.line && o.last <= k.last => contained.push(o),
            _ => keep.push(o),
        }
    }
    Ok((keep, contained))
}

fn read_object(archive: &dyn Archive, name: &str) -> io::Result<Object> {
    let bytes = archive.get(name)?.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("history object {name} is gone")))?;
    let o = Object::decode(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("history object {name}: {e}")))?;
    match parse_name(name) {
        Some((space, r)) if space == o.space && r.line == o.line && r.first == o.first && r.last == o.last() => Ok(o),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("history object {name}: its content is another object's"))),
    }
}

/// The writer: takes entries, keeps them in runs, writes objects. One at a time per archive
/// ([`fold_copy`] holds the stream's lock).
pub struct History<'a> {
    archive: &'a dyn Archive,
    budget: Option<&'a dyn Budget>,
    only: Option<String>,
    spaces: HashMap<String, SpaceState>,
    pending_bytes: usize,
    /// Object chains read into the spaces' caches since they were last dropped.
    cached: usize,
    pub report: Report,
}

impl<'a> History<'a> {
    pub fn new(archive: &'a dyn Archive) -> History<'a> {
        History { archive, budget: None, only: None, spaces: HashMap::new(), pending_bytes: 0, cached: 0, report: Report::default() }
    }
    pub fn with_budget(mut self, budget: Option<&'a dyn Budget>) -> History<'a> {
        self.budget = budget;
        self
    }
    /// Takes the entries of this space only.
    pub fn only(mut self, space: &str) -> History<'a> {
        self.only = Some(space.into());
        self
    }

    fn state(&mut self, space: &str) -> io::Result<&mut SpaceState> {
        if !self.spaces.contains_key(space) {
            let (objs, contained) = listing(self.archive, space)?;
            for o in contained {
                let freed = self.archive.get(&o.name)?.map(|b| b.len() as u64).unwrap_or(0);
                self.archive.delete(&o.name)?;
                if let Some(b) = self.budget {
                    b.give(freed);
                }
                self.report.freed += freed;
            }
            self.spaces.insert(space.to_string(), SpaceState { objs, ..SpaceState::default() });
        }
        Ok(self.spaces.get_mut(space).unwrap())
    }

    /// The chain of the object `o` of `space` (cached). An object that cannot be read as one —
    /// damaged on the disk — is set aside under `<name>.bad` and forgotten (`None`): its
    /// positions are a hole that the copy fills again if it still holds them, and a gap in
    /// `verify` otherwise. A fold never stops at one.
    fn chain_of(&mut self, space: &str, o: &ObjRef) -> io::Result<Option<&Cached>> {
        let archive = self.archive;
        if self.cached >= CACHED_TOTAL && !self.spaces[space].cache.iter().any(|c| c.name == o.name) {
            self.spaces.values_mut().for_each(|s| s.cache = Vec::new());
            self.cached = 0;
        }
        let st = self.spaces.get_mut(space).expect("the space is loaded");
        if let Some(i) = st.cache.iter().position(|c| c.name == o.name) {
            let c = st.cache.remove(i);
            st.cache.push(c);
            return Ok(st.cache.last());
        }
        match read_object(archive, &o.name) {
            Ok(obj) => {
                if st.cache.len() >= CACHED {
                    st.cache.remove(0);
                }
                self.cached += 1;
                st.cache.push(Cached { name: o.name.clone(), first: obj.first, hashes: obj.entries.iter().map(|e| e.0).collect() });
                Ok(st.cache.last())
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::NotFound) => {
                if let Some(bytes) = archive.get(&o.name)? {
                    archive.put(&format!("{}.bad", o.name), &bytes)?;
                    archive.delete(&o.name)?;
                }
                st.objs.retain(|x| x.name != o.name);
                self.report.damaged += 1;
                self.report.note(format!("{space}: DAMAGED object {} set aside ({e}); its positions are refilled from the copy if it still holds them", o.name));
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// The hash held for `pos` of `space` in `line`.
    fn hash_in(&mut self, space: &str, line: u32, pos: u64) -> io::Result<Option<H32>> {
        let st = self.state(space)?;
        if let Some(p) = &st.pending {
            if p.line == line && pos >= p.first && pos < p.next() {
                return Ok(Some(p.entries[(pos - p.first) as usize].0));
            }
        }
        let Some(o) = st.objs.iter().find(|o| o.line == line && o.first <= pos && pos <= o.last).cloned() else { return Ok(None) };
        Ok(self.chain_of(space, &o)?.and_then(|c| c.hashes.get((pos - c.first) as usize).copied()))
    }

    /// The hash held for `pos` of `space` (in the line the position belongs to).
    fn hash_at(&mut self, space: &str, pos: u64) -> io::Result<Option<H32>> {
        let line = self.state(space)?.line_for(pos);
        self.hash_in(space, line, pos)
    }

    /// Does any line hold `hash` at `pos`?
    fn held_anywhere(&mut self, space: &str, pos: u64, hash: &H32) -> io::Result<bool> {
        let lines: Vec<u32> = self.state(space)?.starts().into_keys().collect();
        for line in lines {
            if self.hash_in(space, line, pos)?.as_ref() == Some(hash) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// One journal entry of `space` as the node stored it under `s/<space>/j/<pos>`. Taken if it
    /// is an entry, at that position, whose hash is its content's; where it goes — the end of
    /// its run, a new run after a gap, a new line — is the chain's to say.
    pub fn entry(&mut self, space: &str, pos: u64, bytes: &[u8]) -> io::Result<()> {
        if self.only.as_deref().is_some_and(|o| o != space) || !uno_space::valid_space(space) {
            return Ok(());
        }
        let Some(l) = link_of(bytes).filter(|l| l.pos == pos) else {
            self.report.unreadable += 1;
            self.report.note(format!("{space}: the record at position {pos} is not an entry with its own hash; left out"));
            return Ok(());
        };
        // The usual case: the next entry of the run being gathered.
        let st = self.state(space)?;
        if let Some(p) = &mut st.pending {
            if l.pos == p.next() && l.pos < p.until && l.prev == p.tip() {
                p.entries.push((l.hash, bytes.to_vec()));
                self.pending_bytes += bytes.len();
                self.report.entries += 1;
                if self.pending_bytes > PENDING_BYTES {
                    self.flush()?;
                }
                return Ok(());
            }
        }
        // Held already (in the line the position belongs to, or in an older line: a copy from
        // before a fork folded again)?
        let held = self.hash_at(space, l.pos)?;
        if held == Some(l.hash) || self.held_anywhere(space, l.pos, &l.hash)? {
            self.report.known += 1;
            return Ok(());
        }
        // It contradicts what is held if another entry is at its position or the entry before it
        // is not the one it continues: a new line. (An older stretch folded in under a newer
        // one that does not continue it stays in its line; `verify` names the break.)
        let before = if l.pos > 0 { self.hash_at(space, l.pos - 1)? } else { None };
        let fork = held.is_some() || before.is_some_and(|h| h != l.prev);
        let st = self.spaces.get_mut(space).unwrap();
        let line = if fork { st.max_line() + 1 } else { st.line_for(l.pos) };
        if fork {
            self.report.forks += 1;
            self.report.note(format!("{space}: FORK at position {}: the entry is not the one held there (or does not continue it); kept as line {line}, the old line stays", l.pos));
        } else if before.is_none() && l.pos > 0 {
            match st.end() {
                None => {
                    self.report.late += 1;
                    self.report.note(format!("{space}: the history starts at position {} (the entries before it were never here)", l.pos));
                }
                Some(end) if l.pos > end => {
                    self.report.gaps += 1;
                    self.report.note(format!("{space}: GAP: positions {}..{} never reached this keeper", end + 1, l.pos - 1));
                }
                // An older stretch folded in after a newer one: no news.
                Some(_) => {}
            }
        }
        self.seal(space)?;
        let st = self.spaces.get_mut(space).unwrap();
        let until = st.until(line, l.pos);
        st.pending = Some(Pending { line, first: l.pos, prev: l.prev, entries: vec![(l.hash, bytes.to_vec())], until });
        self.pending_bytes += bytes.len();
        self.report.entries += 1;
        Ok(())
    }

    /// One record of the copy: the guardian's batch of `space`.
    pub fn batch(&mut self, space: &str, batch: &[u8]) -> io::Result<()> {
        self.report.records += 1;
        if self.only.as_deref().is_some_and(|o| o != space) {
            return Ok(());
        }
        let d = match uno_guardian_core::batch::decode(batch) {
            Ok(d) if d.space == space => d,
            _ => {
                self.report.unreadable += 1;
                self.report.note(format!("a record of {space:?} is not a batch of that space; left out"));
                return Ok(());
            }
        };
        if !uno_space::valid_space(&d.space) {
            return Ok(()); // writes outside a commit
        }
        for w in &d.writes {
            if let Write::Put { key, value } = w {
                if let Some((s, pos)) = entry_key(key).filter(|(s, _)| *s == d.space) {
                    self.entry(s, pos, value)?;
                }
            }
        }
        Ok(())
    }

    /// A snapshot of the node's store (the seed of a copy; `uno_guardian_core` view format v1:
    /// `"UNOV" · 1 · next_version u64 · count u64 · (key_len u32 · key · version u64 ·
    /// value_len u32 · value) × count`, keys sorted): `total` bytes from `r`. Only the journal
    /// entries are read into memory, one space at a time. `InvalidData`: not such a snapshot
    /// (what was read before the damage is kept: it was checked entry by entry).
    pub fn snapshot(&mut self, r: &mut impl Read, total: u64) -> io::Result<()> {
        let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, format!("view snapshot: {why}"));
        let mut r = r.take(total);
        let mut head = [0u8; 21];
        r.read_exact(&mut head[..8]).map_err(|_| bad("truncated"))?;
        if &head[..8] == b"UREPHEAD" {
            // The node's checkpoint blob as it is on its disk: the chain head (32 bytes) first.
            let mut chain_head = [0u8; 32];
            r.read_exact(&mut chain_head).map_err(|_| bad("truncated"))?;
            r.read_exact(&mut head[..8]).map_err(|_| bad("truncated"))?;
        }
        r.read_exact(&mut head[8..]).map_err(|_| bad("truncated"))?;
        if &head[..4] != b"UNOV" || head[4] != 1 {
            return Err(bad("not a view snapshot (v1)"));
        }
        let count = u64::from_le_bytes(head[13..21].try_into().unwrap());
        let mut cur: Option<String> = None;
        let mut key = Vec::new();
        for _ in 0..count {
            let mut n = [0u8; 4];
            r.read_exact(&mut n).map_err(|_| bad("truncated"))?;
            let kl = u32::from_le_bytes(n) as u64;
            if kl > 64 << 10 {
                return Err(bad("a key longer than 64 KiB"));
            }
            key.clear();
            (&mut r).take(kl).read_to_end(&mut key)?;
            let mut vv = [0u8; 12];
            if key.len() as u64 != kl || r.read_exact(&mut vv).is_err() {
                return Err(bad("truncated"));
            }
            let vl = u32::from_le_bytes(vv[8..12].try_into().unwrap()) as u64;
            let wanted = core::str::from_utf8(&key).ok().and_then(entry_key).filter(|(s, _)| self.only.as_deref().is_none_or(|o| o == *s) && vl <= crate::frame::MAX_BATCH as u64);
            match wanted {
                Some((space, pos)) => {
                    let mut value = Vec::with_capacity(vl as usize);
                    (&mut r).take(vl).read_to_end(&mut value)?;
                    if value.len() as u64 != vl {
                        return Err(bad("truncated"));
                    }
                    // Keys are sorted: a space's entries come together, in order.
                    if cur.as_deref() != Some(space) {
                        if let Some(prev) = cur.replace(space.to_string()) {
                            self.seal(&prev)?;
                        }
                    }
                    let space = space.to_string();
                    self.entry(&space, pos, &value)?;
                }
                None => {
                    if io::copy(&mut (&mut r).take(vl), &mut io::sink())? != vl {
                        return Err(bad("truncated"));
                    }
                }
            }
        }
        if r.limit() != 0 {
            return Err(bad("trailing bytes"));
        }
        Ok(())
    }

    /// Writes the run gathered for `space`: as objects of at most [`SEAL_ENTRIES`] /
    /// [`SEAL_BYTES`], together with the small object it continues, if there is one (which is
    /// then removed).
    fn seal(&mut self, space: &str) -> io::Result<()> {
        let Some(st) = self.spaces.get_mut(space) else { return Ok(()) };
        let Some(mut p) = st.pending.take() else { return Ok(()) };
        let taken: usize = p.entries.iter().map(|e| e.1.len()).sum();
        self.pending_bytes = self.pending_bytes.saturating_sub(taken);
        if p.entries.is_empty() {
            return Ok(());
        }
        // The object this run continues, if it is small: one object instead of two.
        let mut replaced: Option<(ObjRef, u64)> = None;
        if let Some(o) = st.objs.iter().find(|o| o.line == p.line && o.last + 1 == p.first && ((o.last - o.first) as usize) < MERGE_ENTRIES - 1).cloned() {
            let bytes = self.archive.get(&o.name)?;
            if let Some(old) = bytes.as_deref().filter(|b| b.len() < MERGE_BYTES).and_then(|b| Object::decode(b).ok()) {
                if old.first == o.first && old.last() == o.last && old.entries.last().map(|e| e.0) == Some(p.prev) {
                    let mut entries = old.entries;
                    entries.append(&mut p.entries);
                    p = Pending { line: p.line, first: old.first, prev: old.prev, entries, until: p.until };
                    replaced = Some((o, bytes.map(|b| b.len() as u64).unwrap_or(0)));
                }
            }
        }
        let (mut first, mut prev) = (p.first, p.prev);
        let mut it = p.entries.into_iter().peekable();
        let mut written = Vec::new();
        while it.peek().is_some() {
            let mut entries: Vec<(H32, Vec<u8>)> = Vec::new();
            let mut bytes = 0;
            while let Some(e) = it.next_if(|e| entries.is_empty() || (entries.len() < SEAL_ENTRIES && bytes + e.1.len() <= SEAL_BYTES)) {
                bytes += e.1.len();
                entries.push(e);
            }
            let obj = Object { space: space.to_string(), line: p.line, first, prev, entries };
            let enc = obj.encode();
            if self.budget.is_some_and(|b| !b.take(enc.len() as u64)) {
                return Err(io::Error::new(io::ErrorKind::StorageFull, format!("the history of {space} would go past the keeper's disk limit")));
            }
            if let Err(e) = self.archive.put(&obj.name(), &enc) {
                if let Some(b) = self.budget {
                    b.give(enc.len() as u64);
                }
                return Err(e);
            }
            self.report.objects += 1;
            self.report.bytes += enc.len() as u64;
            (first, prev) = (obj.last() + 1, obj.entries.last().map(|e| e.0).unwrap_or(prev));
            written.push(ObjRef { line: obj.line, first: obj.first, last: obj.last(), name: obj.name() });
        }
        let st = self.spaces.get_mut(space).unwrap();
        if let Some((o, len)) = replaced {
            if !written.iter().any(|w| w.name == o.name) {
                self.archive.delete(&o.name)?;
                if let Some(b) = self.budget {
                    b.give(len);
                }
                self.report.freed += len;
            }
            st.objs.retain(|x| x.name != o.name);
        }
        st.objs.extend(written);
        st.objs.sort();
        Ok(())
    }

    /// Writes everything gathered. Until this returns, entries taken may be in memory only.
    pub fn flush(&mut self) -> io::Result<()> {
        let spaces: Vec<String> = self.spaces.iter().filter(|(_, s)| s.pending.is_some()).map(|(k, _)| k.clone()).collect();
        for s in spaces {
            self.seal(&s)?;
        }
        Ok(())
    }
}

/// How far the copy of a stream is folded: `<stream dir>/history.state`. Losing it costs one
/// more read of the copy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The LSN of the copy's seed that was folded (0: none).
    pub seed: Lsn,
    /// Every record up to this LSN is folded; `hash` is the copy's chain hash there.
    pub folded: Lsn,
    pub hash: H32,
}

impl State {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("history.state")
    }
    pub fn read(dir: &Path) -> State {
        let Ok(text) = std::fs::read_to_string(State::path(dir)) else { return State::default() };
        let mut lines = text.lines();
        if lines.next() != Some("uno-history-state 1") {
            return State::default();
        }
        let mut s = State::default();
        for l in lines {
            let mut w = l.split_whitespace();
            match (w.next(), w.next().and_then(|v| v.parse::<u64>().ok()), w.next()) {
                (Some("seed"), Some(n), _) => s.seed = n,
                (Some("folded"), Some(n), Some(h)) => match hex32(h) {
                    Some(h) => (s.folded, s.hash) = (n, h),
                    None => return State::default(),
                },
                _ => return State::default(),
            }
        }
        s
    }
    pub fn write(&self, dir: &Path) -> io::Result<()> {
        write_atomic(&State::path(dir), format!("uno-history-state 1\nseed {}\nfolded {} {}\n", self.seed, self.folded, hex(&self.hash)).as_bytes())
    }
}

/// The archive next to a copy: `<stream dir>/history/`.
pub fn local_dir(stream_dir: &Path) -> PathBuf {
    stream_dir.join("history")
}

/// One fold of a stream at a time, over processes too (the keeper's background fold, an
/// operator's `history fold`), and none while a re-seed writes the copy's new seed: an exclusive
/// lock on `<stream dir>/history.lock`, held until the file is dropped.
pub fn lock(dir: &Path) -> io::Result<File> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("history.lock"))?;
    f.lock()?;
    Ok(f)
}

/// [`lock`] if it is free now; `None`: a fold (or a re-seed) holds it.
pub fn try_lock(dir: &Path) -> io::Result<Option<File>> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("history.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// The readers' side of [`lock`]: any number of them, never during a fold or a re-seed.
fn lock_shared(dir: &Path) -> io::Result<File> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("history.lock"))?;
    f.lock_shared()?;
    Ok(f)
}

/// The segment files of a stream directory, in order, read only (an old `copy.log` as it is);
/// none: an empty list.
fn copy_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    match copy::source_files(dir) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn seed_unfolded(state: &State, seed: &copy::Seed) -> bool {
    *state == State::default() || seed.lsn > state.folded || state.seed != seed.lsn
}

/// Folds the seed of `files` (if `seed` says there is one) into `h`. A snapshot that is not in
/// the view format is noted and left out; one that is not all there, and I/O errors, are errors.
fn fold_seed(h: &mut History<'_>, files: &[PathBuf], seed: &copy::Seed) -> io::Result<()> {
    let mut f = File::open(&files[0])?;
    if f.metadata()?.len() < copy::SEED_HEAD_LEN as u64 + seed.total {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("the seed at lsn {} is not all on the disk", seed.lsn)));
    }
    f.seek(SeekFrom::Start(copy::SEED_HEAD_LEN as u64))?;
    let mut r = io::BufReader::with_capacity(1 << 20, f);
    match h.snapshot(&mut r, seed.total) {
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            h.report.unreadable += 1;
            h.report.note(format!("the seed at lsn {} is not read: {e}", seed.lsn));
            Ok(())
        }
        r => r,
    }
}

/// Folds what the copy in the stream directory `dir` holds beyond its [`State`] into `archive`:
/// a seed not folded yet, then the records — of the closed segments, or with `include_open` of
/// all of them (only when nothing is appending: before a re-seed, or with the keeper stopped).
/// The state is written as it goes. The copy is not changed.
pub fn fold_copy(dir: &Path, archive: &dyn Archive, include_open: bool, budget: Option<&dyn Budget>) -> io::Result<Report> {
    let held = lock(dir)?;
    fold_copy_locked(dir, archive, include_open, budget, &held)
}

/// [`fold_copy`] by a caller that holds the stream's [`lock`] (and keeps it for what it does
/// next: the keeper, across a re-seed).
pub fn fold_copy_locked(dir: &Path, archive: &dyn Archive, include_open: bool, budget: Option<&dyn Budget>, _held: &File) -> io::Result<Report> {
    let files = copy_files(dir)?;
    let mut state = State::read(dir);
    let was = state.clone();
    let seed = copy::seed_head_in(&files)?;
    let seed_lsn = seed.as_ref().map(|s| s.lsn).unwrap_or(0);
    let mut h = History::new(archive).with_budget(budget);
    // Is the state about this copy? A newer seed: yes, its past. Otherwise the record (or seed)
    // at `folded` must be the one the state names.
    if state != State::default() && seed_lsn <= state.folded {
        let same = seed_lsn == state.seed
            && if state.folded == seed_lsn {
                seed.as_ref().is_some_and(|s| s.hash == state.hash)
            } else {
                copy::records_after(files.clone(), state.folded - 1).next().is_some_and(|r| r.lsn == state.folded && r.hash == state.hash)
            };
        if !same {
            h.report.note(format!("history.state (folded lsn {}) is not about this copy: folding the copy from its start", state.folded));
            state = State::default();
        }
    }
    if let Some(s) = seed.as_ref().filter(|s| seed_unfolded(&state, s)) {
        fold_seed(&mut h, &files, s)?;
        h.flush()?;
        state = State { seed: s.lsn, folded: s.lsn, hash: s.hash };
        state.write(dir)?;
    }
    let mut set = files;
    if !include_open {
        set.pop();
    }
    let mut since = 0;
    for rec in copy::records_after(set, state.folded) {
        h.batch(&rec.space, &rec.batch)?;
        (state.folded, state.hash) = (rec.lsn, rec.hash);
        since += rec.batch.len();
        if since >= STATE_EVERY {
            h.flush()?;
            state.write(dir)?;
            since = 0;
        }
    }
    h.flush()?;
    if state != was {
        state.write(dir)?;
    }
    Ok(h.report)
}

/// Folds another copy — a `stale-*/` directory a re-seed set aside, an exported file — into the
/// history of the stream directory `dir`: its seed and all its records. No state is kept for it.
pub fn fold_other(dir: &Path, from: &Path, archive: &dyn Archive, budget: Option<&dyn Budget>) -> io::Result<Report> {
    let _lock = lock(dir)?;
    let files = copy::source_files(from)?;
    let mut h = History::new(archive).with_budget(budget);
    if let Some(s) = copy::seed_head_in(&files)? {
        fold_seed(&mut h, &files, &s)?;
    }
    for rec in copy::records_after(files, 0) {
        h.batch(&rec.space, &rec.batch)?;
    }
    h.flush()?;
    Ok(h.report)
}

/// The archive as a reader should see it: `archive` plus, in memory, what the copy in `dir`
/// holds beyond the fold's state — for `space` only, or for every space. Nothing is written.
/// The copy's last records may still be on their way to the disk; a torn one ends the read.
pub fn view<'a>(archive: &'a dyn Archive, dir: Option<&Path>, space: Option<&str>) -> io::Result<Overlay<'a>> {
    let ov = Overlay::over(archive);
    if let Some(dir) = dir.filter(|d| d.is_dir()) {
        let _lock = lock_shared(dir)?;
        let files = copy_files(dir)?;
        let state = State::read(dir);
        let mut h = History::new(&ov);
        if let Some(s) = space {
            h = h.only(s);
        }
        if let Some(s) = copy::seed_head_in(&files)?.filter(|s| seed_unfolded(&state, s)) {
            fold_seed(&mut h, &files, &s)?;
        }
        for rec in copy::records_after(files, state.folded) {
            h.batch(&rec.space, &rec.batch)?;
        }
        h.flush()?;
    }
    Ok(ov)
}

/// The spaces the archive holds anything of.
pub fn spaces(archive: &dyn Archive) -> io::Result<Vec<String>> {
    let mut v: Vec<String> = archive.list("")?.iter().filter_map(|n| parse_name(n)).map(|(s, _)| s.to_string()).collect();
    v.dedup();
    Ok(v)
}

/// The objects that make up the history of `space` as it stands: each with the last position it
/// speaks for (a higher line takes over from where it starts), in position order.
fn cover(archive: &dyn Archive, space: &str) -> io::Result<(Vec<(ObjRef, u64)>, Vec<(u32, u64)>)> {
    let (objs, _) = listing(archive, space)?;
    let st = SpaceState { objs, ..SpaceState::default() };
    let starts = st.starts();
    let mut out = Vec::new();
    for o in &st.objs {
        let upto = starts.iter().filter(|(l, _)| **l > o.line).map(|(_, s)| s.saturating_sub(1)).min().unwrap_or(u64::MAX).min(o.last);
        // A higher line starting at 0 leaves nothing of the lower ones.
        let taken_over = starts.iter().any(|(l, s)| *l > o.line && *s <= o.first);
        if !taken_over && upto >= o.first {
            out.push((o.clone(), upto));
        }
    }
    out.sort_by_key(|(o, _)| o.first);
    let forks = starts.into_iter().filter(|(l, _)| *l > 0).collect();
    Ok((out, forks))
}

/// What [`log`] answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Log {
    /// The entries, canonical JSON each, positions ascending from `from` (or from the first one
    /// held after it).
    pub entries: Vec<Vec<u8>>,
    /// The last position held (`None`: the space has no history here).
    pub pos: Option<u64>,
    /// The first position held.
    pub base: Option<u64>,
    /// Stretches inside `base..=pos` that are not held.
    pub gaps: Vec<(u64, u64)>,
}

/// Up to `limit` entries of `space` from position `from`.
pub fn log(archive: &dyn Archive, space: &str, from: u64, limit: usize) -> io::Result<Log> {
    let (cover, _) = cover(archive, space)?;
    let mut out = Log { base: cover.first().map(|(o, _)| o.first), pos: cover.last().map(|(_, upto)| *upto), ..Log::default() };
    let mut next = None;
    for (o, upto) in &cover {
        if let Some(n) = next.filter(|n| *n < o.first) {
            out.gaps.push((n, o.first - 1));
        }
        next = Some(upto + 1);
        if *upto < from || out.entries.len() >= limit {
            continue;
        }
        let obj = read_object(archive, &o.name)?;
        for (i, (_, e)) in obj.entries.into_iter().enumerate() {
            let pos = obj.first + i as u64;
            if pos >= from && pos <= *upto && out.entries.len() < limit {
                out.entries.push(e);
            }
        }
    }
    Ok(out)
}

/// [`Log`] in the shape of the node's `GET …/log` answer, plus `"source": "copy"`.
pub fn log_json(l: &Log) -> Value {
    let entries: Vec<Value> = l.entries.iter().map(|e| serde_json::from_slice(e).unwrap_or(Value::Null)).collect();
    let mut v = json!({"entries": entries, "pos": l.pos, "base": l.base, "source": "copy"});
    if !l.gaps.is_empty() {
        v["gaps"] = json!(l.gaps.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>());
    }
    v
}

/// Recomputes the history of `space`: every entry's position, `prev` link and hash, object by
/// object, from the first position held to the last. `ok` only for one unbroken chain from
/// genesis with no fork; otherwise `error` names the first thing in the way (`chain_broken`,
/// `history_fork`, `history_gap`, `not_from_genesis`, `no_history`) and the lists say the rest.
/// `node`: a `(pos, hash)` the node answered (its head, or the entry before its `base`) — the
/// answer then says whether this chain has that hash there (`"node"`: `matches`, `differs`,
/// `not held`).
pub fn verify(archive: &dyn Archive, space: &str, node: Option<(u64, H32)>) -> io::Result<Value> {
    let (cover, forks) = cover(archive, space)?;
    let Some(base) = cover.first().map(|(o, _)| o.first) else {
        return Ok(json!({"ok": false, "space": space, "source": "copy", "error": "no_history", "message": "the copy holds no entry of this space"}));
    };
    let mut gaps: Vec<(u64, u64)> = Vec::new();
    let mut broken: Option<(u64, String)> = None;
    // The entry before the next one: `(pos, hash)`.
    let mut tip: Option<(u64, H32)> = None;
    let mut genesis = false;
    let mut entries = 0u64;
    let mut node_says = node.map(|_| "not held");
    'objects: for (o, upto) in &cover {
        let obj = match read_object(archive, &o.name) {
            Ok(obj) => obj,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                broken = Some((o.first, e.to_string()));
                break;
            }
            Err(e) => return Err(e),
        };
        let mut prev = obj.prev;
        match tip {
            None => genesis = obj.first == 0 && obj.prev == [0; 32],
            Some((p, _)) if p + 1 < obj.first => gaps.push((p + 1, obj.first - 1)),
            // A line that takes over from another continues it or not: the fork is reported
            // either way; within a line the next object must continue the one before.
            Some((_, h)) if h != obj.prev && !forks.iter().any(|(_, s)| *s == obj.first) => {
                broken = Some((obj.first, "the object does not continue the hash of the entry before it".into()));
                break;
            }
            Some(_) => {}
        }
        for (i, (h, bytes)) in obj.entries.iter().enumerate() {
            let pos = obj.first + i as u64;
            if pos > *upto {
                break;
            }
            let why = match link_of(bytes) {
                None => Some("the entry's hash does not match its content"),
                Some(l) if l.pos != pos => Some("the entry says another position"),
                Some(l) if l.hash != *h => Some("the entry is not the one the object lists"),
                Some(l) if l.prev != prev => Some("prev does not match the hash of the previous entry"),
                Some(_) => None,
            };
            if let Some(why) = why {
                broken = Some((pos, why.into()));
                break 'objects;
            }
            if let Some((np, nh)) = node {
                if np == pos {
                    node_says = Some(if nh == *h { "matches" } else { "differs" });
                }
            }
            prev = *h;
            tip = Some((pos, *h));
            entries += 1;
        }
    }
    let (pos, hash) = tip.map(|(p, h)| (json!(p), json!(hex(&h)))).unwrap_or((Value::Null, Value::Null));
    let mut v = json!({"space": space, "source": "copy", "pos": pos, "hash": hash, "entries": entries, "base": base});
    let error = if let Some((at, why)) = &broken {
        v["at"] = json!(at);
        Some(("chain_broken", why.clone()))
    } else if let Some((line, at)) = forks.first() {
        Some(("history_fork", format!("the node sent two different histories from position {at} (line {line}); both are kept")))
    } else if let Some((a, b)) = gaps.first() {
        Some(("history_gap", format!("positions {a}..{b} never reached the copy")))
    } else if !genesis {
        Some(("not_from_genesis", format!("the copy's history of this space starts at position {base}")))
    } else if node_says == Some("differs") {
        Some(("node_differs", "the node's hash at that position is not this chain's".to_string()))
    } else {
        None
    };
    v["ok"] = json!(error.is_none());
    if let Some((e, m)) = error {
        v["error"] = json!(e);
        v["message"] = json!(m);
    }
    if !gaps.is_empty() {
        v["gaps"] = json!(gaps.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>());
    }
    if !forks.is_empty() {
        v["forks"] = json!(forks.iter().map(|(l, s)| json!({"line": l, "pos": s})).collect::<Vec<_>>());
    }
    if let Some(n) = node_says {
        v["node"] = json!(n);
    }
    Ok(v)
}

/// What the archive holds of each space: `(space, objects, first, last, lines)`.
pub fn status(archive: &dyn Archive) -> io::Result<Vec<(String, usize, u64, u64, usize)>> {
    let mut out = Vec::new();
    for s in spaces(archive)? {
        let (cover, forks) = cover(archive, &s)?;
        if let (Some((f, _)), Some((_, l))) = (cover.first(), cover.last()) {
            out.push((s, cover.len(), f.first, *l, forks.len() + 1));
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
