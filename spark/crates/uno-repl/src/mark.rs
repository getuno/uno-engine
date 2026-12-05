// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! M6b (docs/M6.md): the copy between re-seeds does not grow. The node describes each of its
//! checkpoints in a MARK ([`crate::frame`]): chain position `(lsn, hash)`, the view's length and
//! SHA-256, signed as a SEED is. The keeper builds the view as of `lsn` from what it holds — the
//! copy's seed and its records up to `lsn`, replayed the way a node replays its journal at a
//! start (`uno_guardian_core::MemStore`) — and compares:
//!
//! - **the same** bytes: the copy is the node's, end to end (every batch arrived and applies to
//!   the same view). The view is then a seed the node has signed, though it never sent it: the
//!   copy becomes `seed as of lsn + the records after it` ([`crate::copy::Copy::replace_with`]),
//!   and the files it replaces are set aside;
//! - **not the same**: nothing is touched; the keeper says so loudly and goes on.
//!
//! The view is in memory while it is built (about the node's data, once); the file is written as
//! the view is encoded and hashed, never held twice.

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{format, vec};

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::Digest as _;
use uno_guardian_core::sink::Replay;
use uno_guardian_core::{JournalSink, MemStore, SnapBytes, SnapSource, StoreError, StoreResult};

use crate::chain::{GENESIS, Hash, Lsn};
use crate::copy;
use crate::sign::Sig;

/// A MARK as it arrived (its signature checked by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mark {
    pub lsn: Lsn,
    pub hash: Hash,
    pub total: u64,
    pub digest: Hash,
    pub sig: Sig,
}

/// The file a trimmed copy is built in, in the stream's directory.
pub const TMP: &str = "mark.tmp";

#[derive(Debug)]
pub enum Built {
    /// The copy as of the mark is the node's view. With a file asked for: `path` holds the seed
    /// record as of the mark and the copy's records after it up to `last`; `base` is the LSN of
    /// the seed the copy started from when it was read (0: from batch 1).
    Same { path: Option<PathBuf>, last: Lsn, base: Lsn },
    /// The copy as of the mark is not what the node has. Nothing was changed.
    Differs(String),
    /// The mark is of no use to this copy (it starts at or after it, or does not reach it).
    Skipped(String),
}

/// The copy in `files` as a journal a store replays: its seed, then its records up to `upto`.
struct Source<'a> {
    files: Vec<PathBuf>,
    seed: Option<copy::Seed>,
    mark: &'a Mark,
    /// The chain position the replay reached.
    at: Cell<(Lsn, Hash)>,
    /// Where the view goes (after the seed's header), if it is kept.
    out: RefCell<Option<BufWriter<File>>>,
    differs: RefCell<Option<String>>,
}

fn io_err(what: &str, e: io::Error) -> StoreError {
    StoreError(format!("{what}: {e}"))
}

impl JournalSink for Source<'_> {
    fn append(&self, _batch: &[u8]) -> StoreResult<Lsn> {
        Err(StoreError("the copy is only read here".into()))
    }
    fn flush(&self, _lsn: Lsn) -> StoreResult<()> {
        Err(StoreError("the copy is only read here".into()))
    }
    fn replay(&self) -> StoreResult<Replay<'_>> {
        let upto = self.mark.lsn;
        Ok(Box::new(copy::records_in(self.files.clone()).take_while(move |r| r.lsn <= upto).map(move |r| {
            self.at.set((r.lsn, r.hash));
            Ok((r.lsn, r.batch))
        })))
    }
    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        let mut all = Vec::new();
        Ok(self.snapshot_stream(&mut |_, piece| {
            all.extend_from_slice(piece);
            Ok(())
        })?
        .map(|upto| (upto, all)))
    }
    /// The seed's snapshot from the first file, a MiB at a time, its digest checked.
    fn snapshot_stream(&self, each: &mut dyn FnMut(Lsn, &[u8]) -> StoreResult<()>) -> StoreResult<Option<Lsn>> {
        let Some(seed) = &self.seed else { return Ok(None) };
        let mut f = File::open(&self.files[0]).map_err(|e| io_err("the copy's seed", e))?;
        f.seek(SeekFrom::Start(copy::SEED_HEAD_LEN as u64)).map_err(|e| io_err("the copy's seed", e))?;
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; (1 << 20).min(seed.total.max(1)) as usize];
        let mut left = seed.total;
        while left > 0 {
            let n = buf.len().min(left as usize);
            f.read_exact(&mut buf[..n]).map_err(|e| io_err("the copy's seed", e))?;
            hasher.update(&buf[..n]);
            each(seed.lsn, &buf[..n])?;
            left -= n as u64;
        }
        if <[u8; 32]>::from(hasher.finalize()) != seed.digest {
            return Err(StoreError(format!("the copy's seed (lsn {}) does not match its digest", seed.lsn)));
        }
        Ok(Some(seed.lsn))
    }
    fn wants_checkpoint(&self) -> bool {
        false
    }
    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        self.checkpoint_stream(&SnapBytes(snapshot), upto)
    }
    fn streams_checkpoints(&self) -> bool {
        true
    }
    /// The view as of the mark, as the node's checkpoint encodes it: hashed, compared, and
    /// written after the seed's header if a file is wanted.
    fn checkpoint_stream(&self, snap: &dyn SnapSource, _upto: Lsn) -> StoreResult<()> {
        let m = self.mark;
        if snap.len() != m.total {
            *self.differs.borrow_mut() = Some(format!("the view built from the copy is {} bytes, the node's {}", snap.len(), m.total));
            return Err(StoreError("differs".into()));
        }
        let mut out = self.out.borrow_mut();
        if let Some(o) = out.as_mut() {
            o.write_all(&copy::seed_head(m.lsn, &m.hash, m.total, &m.digest, &m.sig)).map_err(|e| io_err(TMP, e))?;
        }
        let mut hasher = sha2::Sha256::new();
        snap.write_to(&mut |piece| {
            hasher.update(piece);
            match out.as_mut() {
                Some(o) => o.write_all(piece).map_err(|e| io_err(TMP, e)),
                None => Ok(()),
            }
        })?;
        if <[u8; 32]>::from(hasher.finalize()) != m.digest {
            *self.differs.borrow_mut() = Some(format!("the view built from the copy ({} bytes) does not hash to the node's digest", m.total));
            return Err(StoreError("differs".into()));
        }
        Ok(())
    }
}

/// Builds the view as of `mark` from the copy in `dir` and compares it with the node's. With
/// `keep`, the trimmed copy is left in `<dir>/mark.tmp` (not yet synced) for
/// [`crate::copy::Copy::replace_with`]; whatever else happens the file is removed.
/// The copy's records up to the mark are durable (the keeper acknowledged them); the open
/// segment may be growing meanwhile.
pub fn build(dir: &Path, mark: &Mark, keep: bool) -> io::Result<Built> {
    let files = copy::segments(dir)?;
    let seed = copy::seed_head_in(&files)?;
    let base = seed.as_ref().map(|s| s.lsn).unwrap_or(0);
    if base >= mark.lsn {
        return Ok(Built::Skipped(format!("the copy starts at lsn {base}")));
    }
    let path = dir.join(TMP);
    let out = match keep {
        true => Some(BufWriter::with_capacity(1 << 20, copy::create_private(&path)?)),
        false => None,
    };
    let at = seed.as_ref().map(|s| (s.lsn, s.hash)).unwrap_or((0, GENESIS));
    let src = Source { files: files.clone(), seed, mark, at: Cell::new(at), out: RefCell::new(out), differs: RefCell::new(None) };
    let r = (|| -> io::Result<Built> {
        let other = |e: StoreError| io::Error::new(io::ErrorKind::InvalidData, format!("the copy does not replay: {e}"));
        let (store, _) = MemStore::with_sink(src).map_err(other)?;
        let src = store.sink();
        let (lsn, hash) = src.at.get();
        if lsn < mark.lsn {
            return Ok(Built::Skipped(format!("the copy is readable up to lsn {lsn} only")));
        }
        if hash != mark.hash {
            return Ok(Built::Differs(format!("the copy's chain at lsn {lsn} is not the node's")));
        }
        if let Err(e) = store.checkpoint() {
            return match src.differs.borrow_mut().take() {
                Some(why) => Ok(Built::Differs(why)),
                None => Err(io::Error::other(format!("the view as of lsn {lsn}: {e}"))),
            };
        }
        let out = src.out.borrow_mut().take();
        drop(store); // the view is not needed any more
        let Some(mut out) = out else { return Ok(Built::Same { path: None, last: mark.lsn, base }) };
        // The records the copy already holds after the mark; what arrives from here on is added
        // under the copy's lock.
        let mut last = mark.lsn;
        let mut buf = Vec::new();
        for r in copy::records_after(files, mark.lsn) {
            buf.clear();
            copy::encode(&mut buf, r.lsn, &r.prev, &r.space, &r.batch, &r.sig);
            out.write_all(&buf)?;
            last = r.lsn;
        }
        out.flush()?;
        Ok(Built::Same { path: Some(path.clone()), last, base })
    })();
    if !matches!(r, Ok(Built::Same { path: Some(_), .. })) {
        let _ = std::fs::remove_file(&path);
    }
    r
}
