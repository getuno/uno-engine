// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The synchronous copy of the journal (M1_SPEC §14) as a [`JournalSink`] wrapper: every batch
//! the inner sink takes is also handed to the copy keeper (`uno-repl-recv`) through
//! [`Replicator`]; the request is answered only after the keeper's ACK ([`confirm_copy`]).
//!
//! Division of labour with the inner sink: `append`/`flush` keep their contract (local
//! durability, group commit); the copy's confirmation is a step of the request, not of
//! `flush` — so a keeper that is away makes requests fail (`503 copy_unavailable`) instead of
//! turning the guardian off for good ("a flush error is final").
//!
//! The chain. The keeper checks a hash chain over all batches since LSN 1. A journal with
//! checkpoints (`uno-store-log`) no longer holds old batches, so the chain head is kept in
//! `<state>/repl.head`, written at every checkpoint before the inner sink is allowed to drop
//! anything: line 1 `lsn hash` — the head at this checkpoint; line 2 — the head at the one
//! before (the journal keeps every batch after it: `uno-store-log` frees only what the
//! checkpoint before the previous one needed). At start line 1 is read and the replayed
//! batches are folded onto it. Without the file (plain `store.log`) the fold starts at the
//! genesis.
//!
//! Catch-up from the journal (the keeper lost its copy, or the window overflowed in `degrade`)
//! needs batches by LSN: `store.log` gives them by line ([`line_source`]), `uno-store-log` (also
//! under `pdsim:`, same file format) by walking its segments ([`journal_source`]). It starts
//! from the [`Chain::anchor`] — the keeper's own position when the chain still remembers its
//! hash, else the oldest point the journal still holds; a keeper behind that cannot be caught up
//! from this node: the replicator re-seeds it with the newest checkpoint's view snapshot
//! (`uno-repl` SEED; the sink keeps the last snapshot it wrote for that, [`ReplSink::seeder`]),
//! unless `FND_REPL_SEED=never` (then it fails and an operator decides).

use std::cell::Cell;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use uno_guardian::sink::Replay;
use uno_guardian::{JournalSink, Lsn, Response, StoreError, StoreResult};
use uno_repl::chain::{self, GENESIS, Hash};
use uno_repl::replicator::{self, Replicator, Source, WaitError};

thread_local! {
    /// The copy LSN of the last batch this thread appended (0: none since the last take).
    static LAST_LSN: Cell<Lsn> = const { Cell::new(0) };
}

/// The LSN the current request has to wait for, and clears it.
pub fn take_last_lsn() -> Lsn {
    LAST_LSN.with(|c| c.replace(0))
}

const HEAD_FILE: &str = "repl.head";
/// Recent `(lsn, hash)` pairs kept for `checkpoint(_, upto)`: `upto` is never far behind.
const RING: usize = 65536;

struct Chain {
    last: Lsn,
    head: Hash,
    recent: VecDeque<(Lsn, Hash)>,
    /// The head saved at the newest checkpoint (`repl.head` line 1).
    saved: Option<(Lsn, Hash)>,
    /// The oldest point of the chain the journal still holds every batch after.
    base: (Lsn, Hash),
}

impl Chain {
    fn new(last: Lsn, head: Hash, saved: Option<(Lsn, Hash)>, base: (Lsn, Hash)) -> Chain {
        Chain { last, head, recent: VecDeque::new(), saved, base }
    }

    /// Where a catch-up of a keeper at `keeper` reads the journal from: a point `(lsn, hash)` of
    /// this chain with `lsn <= keeper` (see [`uno_repl::replicator::Anchor`]).
    fn anchor(&self, keeper: Lsn) -> Option<(Lsn, Hash)> {
        if keeper < self.base.0 {
            return None;
        }
        Some(self.hash_at(keeper).map(|h| (keeper, h)).unwrap_or(self.base))
    }

    fn push(&mut self, lsn: Lsn, space: &str, batch: &[u8]) -> StoreResult<Hash> {
        if lsn != self.last + 1 {
            return Err(StoreError(format!(
                "journal batch {lsn} after the copy's chain head {} — the batches between are gone (checkpointed) and {HEAD_FILE} is behind; the copy cannot continue this journal",
                self.last
            )));
        }
        let h = chain::batch_hash(&self.head, lsn, space, batch);
        self.last = lsn;
        self.head = h;
        if self.recent.len() == RING {
            self.recent.pop_front();
        }
        self.recent.push_back((lsn, h));
        Ok(h)
    }
    fn hash_at(&self, lsn: Lsn) -> Option<Hash> {
        if lsn == 0 {
            return Some(GENESIS);
        }
        if lsn == self.last {
            return Some(self.head);
        }
        for (l, h) in [Some(self.base), self.saved].into_iter().flatten() {
            if l == lsn {
                return Some(h);
            }
        }
        self.recent.iter().find(|(l, _)| *l == lsn).map(|(_, h)| *h)
    }
}

/// The journal's room, as far as the copy cares: may a checkpoint that would cut the copy off
/// wait? (It may while the journal's ring is less than 3/4 full.)
pub trait RingPressure {
    /// The journal must checkpoint now or soon run out of room.
    fn ring_pressed(&self) -> bool {
        false
    }
}

/// A [`JournalSink`] that also copies every batch to the keeper. [`ReplSink::passthrough`]
/// does nothing but delegate (no `FND_REPL`).
pub struct ReplSink<J> {
    inner: J,
    chain: Arc<Mutex<Chain>>,
    head_file: Option<PathBuf>,
    pending: Mutex<Option<(replicator::Config, Option<Source>)>>,
    repl: OnceLock<Arc<Replicator>>,
    /// A checkpoint is being held back for the copy (logged once per episode).
    deferring: std::sync::atomic::AtomicBool,
    /// The newest view snapshot written (or read at start): `(upto, hash, bytes)` — what a
    /// keeper that fell behind the journal is re-seeded with.
    seed: Arc<Mutex<Option<(Lsn, Hash, Vec<u8>)>>>,
    /// Batches appended but not yet on the disk: the replicator gets them at the flush that
    /// covers them (or a checkpoint), not before — what the keeper holds this journal holds
    /// (the node's MEDIUM-4 of review 11.11, `uno-guardian-link` `repl.rs`).
    held: Mutex<VecDeque<(Lsn, String, Vec<u8>)>>,
}

impl<J: JournalSink> ReplSink<J> {
    pub fn passthrough(inner: J) -> ReplSink<J> {
        ReplSink { inner, chain: Arc::new(Mutex::new(Chain::new(0, GENESIS, None, (0, GENESIS)))), head_file: None, pending: Mutex::new(None), repl: OnceLock::new(), deferring: Default::default(), seed: Default::default(), held: Default::default() }
    }

    /// With a copy: reads `<state>/repl.head` (if any) as the chain's starting point. Call
    /// [`ReplSink::start`] after the store replayed.
    pub fn with_copy(inner: J, cfg: replicator::Config, state: &Path, source: Option<Source>) -> Result<ReplSink<J>, String> {
        let mut s = ReplSink::tracking(inner, state)?;
        s.pending = Mutex::new(Some((cfg, source)));
        Ok(s)
    }

    /// The chain and `repl.head` kept as with a copy, but no keeper to send to: a restore
    /// writes the journal a copy will continue ([`crate::restore`]).
    pub fn tracking(inner: J, state: &Path) -> Result<ReplSink<J>, String> {
        let head_file = state.join(HEAD_FILE);
        let (saved, base) = match std::fs::read_to_string(&head_file) {
            Ok(s) => {
                let line = |n: usize| -> Result<Option<(Lsn, Hash)>, String> {
                    let Some(l) = s.lines().nth(n).filter(|l| !l.trim().is_empty()) else { return Ok(None) };
                    let mut it = l.split_whitespace();
                    let lsn: Lsn = it.next().and_then(|v| v.parse().ok()).ok_or_else(|| format!("{}: bad content", head_file.display()))?;
                    let h = it.next().and_then(uno_repl::sign::unhex::<32>).ok_or_else(|| format!("{}: bad hash", head_file.display()))?;
                    Ok(Some((lsn, h)))
                };
                let saved = line(0)?.ok_or_else(|| format!("{}: empty", head_file.display()))?;
                // A file from before line 2 existed: the journal is only known to hold what
                // follows the newest checkpoint.
                (Some(saved), line(1)?.unwrap_or(saved))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, (0, GENESIS)),
            Err(e) => return Err(format!("{}: {e}", head_file.display())),
        };
        let (last, head) = saved.unwrap_or((0, GENESIS));
        Ok(ReplSink {
            inner,
            chain: Arc::new(Mutex::new(Chain::new(last, head, saved, base))),
            head_file: Some(head_file),
            pending: Mutex::new(None),
            repl: OnceLock::new(),
            deferring: Default::default(),
            seed: Default::default(),
            held: Default::default(),
        })
    }

    /// Writes `repl.head` for a state that starts from a seed: both lines `(lsn, hash)` — the
    /// chain is known from there and the journal holds everything after it.
    pub fn write_seed_head(state: &Path, lsn: Lsn, hash: &Hash) -> Result<(), String> {
        write_head(&state.join(HEAD_FILE), (lsn, *hash), (lsn, *hash)).map_err(|e| e.0)
    }

    /// The newest view snapshot this sink wrote or read, as `(upto, hash, bytes)`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn seed_snapshot(&self) -> Option<(Lsn, Hash)> {
        self.seed.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(l, h, _)| (*l, *h))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn inner(&self) -> &J {
        &self.inner
    }

    /// The chain's last LSN and head (what the keeper would have after everything appended).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn chain_head(&self) -> (Lsn, Hash) {
        let c = self.chain();
        (c.last, c.head)
    }

    /// The replicator, once started.
    pub fn copy(&self) -> Option<&Arc<Replicator>> {
        self.repl.get()
    }

    /// Starts the copy after replay: the chain head is now the journal's end.
    pub fn start(&self) {
        let Some((cfg, source)) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
        let (last, head) = {
            let c = self.chain.lock().unwrap_or_else(|e| e.into_inner());
            (c.last, c.head)
        };
        let source: Source = source.unwrap_or_else(|| Box::new(|_| None));
        let chain = self.chain.clone();
        let mut cfg = cfg;
        cfg.anchor = Some(Box::new(move |keeper| chain.lock().unwrap_or_else(|e| e.into_inner()).anchor(keeper)));
        if cfg.seed.is_none() {
            let seed = self.seed.clone();
            cfg.seed = Some(Box::new(move || seed.lock().unwrap_or_else(|e| e.into_inner()).clone()));
        }
        let r = Replicator::start(cfg, last, head, source);
        let _ = self.repl.set(Arc::new(r));
    }

    /// The held batches up to `upto` (now on the disk) to the replicator, in order (the lock held
    /// throughout: flushes of several threads hand them over in LSN order).
    fn release(&self, upto: Lsn) -> StoreResult<()> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while held.front().is_some_and(|(l, _, _)| *l <= upto) {
            let Some((lsn, space, b)) = held.pop_front() else { break };
            if let Some(r) = self.repl.get() {
                let copy_lsn = r.append(&space, &b);
                if copy_lsn != lsn {
                    return Err(StoreError(format!("copy lsn {copy_lsn} != journal lsn {lsn}: the copy's numbering diverged")));
                }
            }
        }
        Ok(())
    }

    /// Batches appended and not yet handed to the replicator (waiting for the disk).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn held(&self) -> usize {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn chain(&self) -> std::sync::MutexGuard<'_, Chain> {
        self.chain.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn active(&self) -> bool {
        self.head_file.is_some()
    }

    /// `(lsn, hash)` durably into `repl.head` (line 1; the head saved before it becomes line 2
    /// and the chain's base): tmp file, fsync, rename, directory fsync.
    fn save_head(&self, lsn: Lsn, hash: &Hash) -> StoreResult<()> {
        let Some(path) = &self.head_file else { return Ok(()) };
        let prev = self.chain().saved.unwrap_or((0, GENESIS));
        write_head(path, (lsn, *hash), prev)?;
        let mut c = self.chain();
        c.saved = Some((lsn, *hash));
        c.base = prev;
        Ok(())
    }
}

/// `repl.head` durably: line 1 `head`, line 2 `prev` — tmp file, fsync, rename, directory fsync.
fn write_head(path: &Path, head: (Lsn, Hash), prev: (Lsn, Hash)) -> StoreResult<()> {
    let io = |e: std::io::Error| StoreError(format!("{}: {e}", path.display()));
    let tmp = path.with_extension("head.tmp");
    {
        let mut f = File::create(&tmp).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(io)?;
        }
        f.write_all(format!("{} {}\n{} {}\n", head.0, uno_repl::sign::hex(&head.1), prev.0, uno_repl::sign::hex(&prev.1)).as_bytes()).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, path).map_err(io)?;
    if let Some(dir) = path.parent() {
        File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
    }
    Ok(())
}

/// `space` of a batch in `uno-guardian-core` encoding v1 (`UNOB` · ver · flags · len u16 · space …).
pub fn space_of_batch(b: &[u8]) -> String {
    if b.len() < 8 || &b[..4] != b"UNOB" {
        return String::new();
    }
    let n = u16::from_le_bytes([b[6], b[7]]) as usize;
    b.get(8..8 + n).and_then(|s| std::str::from_utf8(s).ok()).unwrap_or("").to_string()
}

impl<J: JournalSink + RingPressure> JournalSink for ReplSink<J> {
    fn max_batch(&self) -> Option<usize> {
        self.inner.max_batch()
    }
    fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
        if !self.active() {
            return self.inner.append(b);
        }
        // No waiting for the copy here: an error from `append` is final for the store (it turns
        // read-only until a restart). Room in the copy's window is waited for before the request
        // reaches the store ([`admit`]); a batch past it only makes the window a little longer.
        let repl = self.repl.get();
        let lsn = self.inner.append(b)?;
        let space = space_of_batch(b);
        self.chain().push(lsn, &space, b)?;
        if repl.is_some() {
            // To the replicator once on the disk: a batch this node loses in a crash before its
            // flush would leave the keeper ahead of the journal (`Fatal::Ahead`) — the copy
            // broken for good. The request waits for it after the guardian's sync.
            self.held.lock().unwrap_or_else(|e| e.into_inner()).push_back((lsn, space, b.to_vec()));
            LAST_LSN.with(|c| c.set(lsn));
        }
        Ok(lsn)
    }

    fn flush(&self, lsn: Lsn) -> StoreResult<()> {
        self.inner.flush(lsn)?;
        self.release(lsn)
    }

    fn replay(&self) -> StoreResult<Replay<'_>> {
        let it = self.inner.replay()?;
        if !self.active() {
            return Ok(it);
        }
        // Fold the replayed batches onto the saved head; batches at or before it (an older
        // checkpoint than the head file) are already in the chain.
        Ok(Box::new(it.map(move |item| {
            let (lsn, bytes) = item?;
            let mut c = self.chain();
            if lsn > c.last {
                c.push(lsn, &space_of_batch(&bytes), &bytes)?;
            }
            Ok((lsn, bytes))
        })))
    }

    fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
        let snap = self.inner.snapshot()?;
        if self.active() {
            if let Some((upto, bytes)) = &snap {
                // The head file was written for this very checkpoint: its hash is the chain's.
                if let Some(h) = self.chain().hash_at(*upto) {
                    *self.seed.lock().unwrap_or_else(|e| e.into_inner()) = Some((*upto, h, bytes.clone()));
                }
            }
        }
        Ok(snap)
    }

    /// The inner sink's policy, except while the copy lags: a checkpoint makes the journal free
    /// what only the previous checkpoint needed, i.e. the batches up to the head saved now —
    /// if the keeper has not confirmed them yet (it is away, `degrade`), the catch-up would have
    /// nothing to read them from. So the checkpoint waits for the copy, until the ring is
    /// pressed (then the node goes on and the keeper must be re-seeded if it is still behind).
    fn wants_checkpoint(&self) -> bool {
        use std::sync::atomic::Ordering;
        if !self.inner.wants_checkpoint() {
            return false;
        }
        if let Some(r) = self.repl.get() {
            let cut = self.chain().saved.map(|(l, _)| l).unwrap_or(0);
            let acked = r.acked();
            if acked < cut {
                if !self.inner.ring_pressed() {
                    if !self.deferring.swap(true, Ordering::Relaxed) {
                        eprintln!("[fnd] checkpoint held back: the copy has lsn {acked}, the journal must keep the batches after {cut} until it catches up");
                    }
                    return false;
                }
                eprintln!("[fnd] checkpoint despite the copy at lsn {acked}: the journal ring is pressed; batches up to {cut} may become unreachable for its catch-up");
            }
            if self.deferring.swap(false, Ordering::Relaxed) {
                eprintln!("[fnd] checkpoint resumed (copy at lsn {acked})");
            }
        }
        true
    }

    fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
        if self.active() {
            let hash = self.chain().hash_at(upto).ok_or_else(|| StoreError(format!("copy: no chain hash kept for batch {upto} (checkpoint too far behind the journal)")))?;
            // Durable before the inner sink may drop the batches the head stands for.
            self.save_head(upto, &hash)?;
            self.inner.checkpoint(snapshot, upto)?;
            // Everything up to the checkpoint is on the disk now.
            self.release(upto)?;
            // Kept for a keeper that falls behind the journal (re-seed): the journal holds every
            // batch after `upto` from here on.
            *self.seed.lock().unwrap_or_else(|e| e.into_inner()) = Some((upto, hash, snapshot.to_vec()));
            return Ok(());
        }
        self.inner.checkpoint(snapshot, upto)
    }
}

/// `FND_REPL*` → the replicator's config and the request policy (secrets from the key file,
/// never logged). `Ok(None)`: no copy.
pub fn config_from_env() -> Result<Option<(replicator::Config, CopyPolicy)>, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let Some(addr) = env("FND_REPL") else { return Ok(None) };
    let file = env("FND_REPL_KEY_FILE").ok_or("FND_REPL is set: FND_REPL_KEY_FILE (REPL_PSK, REPL_NODE_KEY, REPL_KEEPER_PUB) is required")?;
    let keys = uno_repl::recv::env_file(Path::new(&file)).map_err(|e| format!("{file}: {e}"))?;
    let get = |k: &str| keys.get(k).cloned().or_else(|| env(k)).ok_or_else(|| format!("{file}: {k} missing"));
    let psk = uno_repl::sign::unhex::<32>(&get("REPL_PSK")?).ok_or("REPL_PSK: want 32 bytes hex")?;
    let seed = uno_repl::sign::unhex::<32>(&get("REPL_NODE_KEY")?).ok_or("REPL_NODE_KEY: want 32 bytes hex")?;
    let keeper = uno_repl::sign::unhex::<32>(&get("REPL_KEEPER_PUB")?).ok_or("REPL_KEEPER_PUB: want 32 bytes hex")?;
    let stream = env("FND_REPL_STREAM").unwrap_or_else(|| "fnd-n".into());
    if !uno_repl::valid_stream(&stream) {
        return Err(format!("FND_REPL_STREAM={stream}: lower-case letters, digits, '-', '_', '.'; up to 64"));
    }
    let strict = env("FND_REPL_POLICY").as_deref() != Some("degrade");
    let timeout = Duration::from_millis(env("FND_REPL_TIMEOUT_MS").and_then(|v| v.parse().ok()).unwrap_or(1000));
    let mut cfg = replicator::Config::new(&addr, psk, uno_repl::sign::NodeKey::from_seed(&seed), keeper, &stream);
    if let Some(n) = env("FND_REPL_WINDOW").and_then(|v| v.parse::<usize>().ok()).filter(|n| *n > 0) {
        cfg.window.max_entries = n;
    }
    if !strict {
        // The node runs on while the copy is away: a full window spills into the journal and is
        // re-sent from there when the keeper is back (store.log by line, uno-store-log by walk).
        cfg.window.overflow = uno_repl::Overflow::Detach;
    }
    match env("FND_REPL_SEED").as_deref() {
        None | Some("auto") => {}
        // No snapshot is ever offered: a keeper behind the journal stays failed for an operator.
        Some("never") => cfg.seed = Some(Box::new(|| None)),
        Some(other) => return Err(format!("FND_REPL_SEED={other}: want auto or never")),
    }
    Ok(Some((cfg, CopyPolicy { strict, timeout, addr, stream })))
}

/// Before a request that may write reaches the store (`strict`): room in the copy's window,
/// waited for up to the policy's timeout. A keeper away for longer than the window holds is then
/// answered `503 copy_unavailable` + `Retry-After` with nothing written anywhere (nothing
/// diverges, the same id is safe to retry); when the keeper is back the window drains and writes
/// go on — no restart. A keeper known away ([`Replicator::away`]: its connection broke
/// or could not be made, or an answer waited the whole timeout for it) refuses the write the same
/// way at once, until it is back and caught up — as the node does. `len`: the request body, a
/// lower bound of its batch.
pub fn admit(repl: &Replicator, policy: &CopyPolicy, len: usize) -> Result<(), Response> {
    if !policy.strict {
        return Ok(()); // degrade: the window spills into the journal, never waits
    }
    let why = if repl.away() {
        format!("the copy keeper is away (it has lsn {}, this host {}): a write is refused before it is made until the keeper is back and caught up; nothing was written", repl.acked(), repl.last())
    } else {
        match repl.reserve(len + 4096, policy.timeout) {
            Ok(()) => return Ok(()),
            Err(WaitError::Timeout | WaitError::Away) => format!("the copy keeper has not confirmed the last {} writes (its window is full); nothing was written", repl.last() - repl.acked()),
            Err(WaitError::Failed(e)) => format!("the copy failed: {e}; nothing was written"),
        }
    };
    let mut r = Response::json(503, &serde_json::json!({"error": "copy_unavailable", "message": format!("{why}; retry (the same id is safe)")}));
    r.headers.push(("access-control-allow-origin".into(), "*".into()));
    r.headers.push(("access-control-expose-headers".into(), uno_guardian::api::EXPOSED_HEADERS.into()));
    r.headers.push(("retry-after".into(), "1".into()));
    Err(r)
}

/// What a request does when the copy has not confirmed.
#[derive(Clone, Debug)]
pub struct CopyPolicy {
    pub strict: bool,
    pub timeout: Duration,
    pub addr: String,
    pub stream: String,
}

/// After the guardian answered: the copy must confirm what the answer rests on — the request's
/// own batches, or (a read) everything appended when it was computed. Without the ACK, `strict`
/// turns the answer into `503 copy_unavailable`. A keeper known away is not waited for
/// ([`Replicator::confirm`]): `degrade` answers at once with durability `node`, `strict` refuses
/// at once; the wait that runs out its timeout is what makes a silent keeper known away.
pub fn confirm_copy(repl: &Replicator, policy: &CopyPolicy, before: Lsn, a: &mut Response) {
    let wrote = take_last_lsn();
    if wrote == 0 && a.status >= 300 {
        return; // nothing was written and nothing is shown
    }
    let need = if wrote > 0 { wrote } else { before };
    let durability = match repl.confirm(need, policy.timeout) {
        Ok(()) => "node+copy",
        Err(e) => {
            if policy.strict {
                let what = if wrote > 0 { "the write is on this node but its copy did not confirm" } else { "the copy did not confirm what this answer shows" };
                let mut r = Response::json(503, &serde_json::json!({"error": "copy_unavailable", "message": format!("{what}: {e}; retry (the same id is safe)")}));
                r.headers.push(("access-control-allow-origin".into(), "*".into()));
                r.headers.push(("access-control-expose-headers".into(), uno_guardian::api::EXPOSED_HEADERS.into()));
                r.headers.push(("retry-after".into(), "1".into()));
                *a = r;
            }
            "node"
        }
    };
    a.headers.push(("x-uno-durability".into(), durability.into()));
    if let Some((_, v)) = a.headers.iter_mut().find(|(k, _)| k == "access-control-expose-headers") {
        v.push_str(", x-uno-durability");
    }
}

/// Batch `lsn` of `<state>/store.log` for the keeper's catch-up: valid line `lsn` decoded as the
/// sink does ([`crate::filestore::parse`]). The index of line offsets is built lazily and
/// extended as the file grows.
pub fn line_source(state: &Path) -> Source {
    let ix = Arc::new(Mutex::new(LineIndex { path: state.join("store.log"), lines: Vec::new(), scanned: 0 }));
    Box::new(move |lsn| ix.lock().unwrap_or_else(|e| e.into_inner()).get(lsn))
}

/// Batch `lsn` of a `uno-store-log` journal file (`FND_STORE=log:` / `pdsim:` — the same
/// format) for the keeper's catch-up: a second, read-only use of the file, walked by
/// [`uno_store_log::BatchReader`] while the writer appends. `None` past the end of what is
/// written, or for a batch a checkpoint freed (logged).
pub fn journal_source(path: &Path) -> Source {
    use uno_store_log::{BatchRead, BatchReader, FileBlockDevice};
    let path = path.to_path_buf();
    let st: Mutex<Option<(FileBlockDevice, BatchReader)>> = Mutex::new(None);
    Box::new(move |lsn| {
        let mut g = st.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            match FileBlockDevice::open_existing(&path) {
                Ok(d) => *g = Some((d, BatchReader::new())),
                Err(e) => {
                    eprintln!("[fnd] copy catch-up: {}: {e}", path.display());
                    return None;
                }
            }
        }
        let (dev, rd) = g.as_mut()?;
        match rd.read(dev, lsn) {
            Ok(BatchRead::Found(b)) => Some((space_of_batch(&b), b)),
            Ok(BatchRead::NotYet) => None,
            Ok(BatchRead::Gone { oldest }) => {
                eprintln!("[fnd] copy catch-up: batch {lsn} is no longer in {} (the oldest kept is {oldest})", path.display());
                None
            }
            Err(e) => {
                eprintln!("[fnd] copy catch-up: {}: {e}", path.display());
                *g = None;
                None
            }
        }
    })
}

struct LineIndex {
    path: PathBuf,
    /// `(offset, length including '\n')` of valid line `i+1`.
    lines: Vec<(u64, u32)>,
    scanned: u64,
}

impl LineIndex {
    fn get(&mut self, lsn: Lsn) -> Option<(String, Vec<u8>)> {
        if lsn == 0 {
            return None;
        }
        if lsn as usize > self.lines.len() {
            self.extend().ok()?;
        }
        let &(off, len) = self.lines.get(lsn as usize - 1)?;
        let mut f = File::open(&self.path).ok()?;
        f.seek(SeekFrom::Start(off)).ok()?;
        let mut buf = vec![0u8; len as usize];
        f.read_exact(&mut buf).ok()?;
        let line = std::str::from_utf8(&buf).ok()?.trim_end_matches('\n');
        let batch = crate::filestore::parse(line)?;
        Some((space_of_batch(&batch), batch))
    }

    fn extend(&mut self) -> std::io::Result<()> {
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(self.scanned))?;
        let mut r = BufReader::new(f);
        let mut off = self.scanned;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = r.read_until(b'\n', &mut buf)?;
            if n == 0 || buf.last() != Some(&b'\n') {
                break; // end, or an unfinished line
            }
            let line = std::str::from_utf8(&buf).ok().map(|s| s.trim_end_matches('\n'));
            if line.is_some_and(|l| crate::filestore::parse(l).is_some()) {
                self.lines.push((off, n as u32));
            }
            off += n as u64;
            self.scanned = off;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filestore::HostSink;
    use crate::logsink::{LogSink, Policy};
    use uno_guardian::batch::{NO_POS, encode_writes};
    use uno_guardian::{MemStore, Store, Write};

    /// Over `uno-store-log` with a checkpoint every 3 batches: the head file keeps the chain
    /// where replay can no longer recompute it, and a restart continues the same chain.
    #[test]
    fn chain_head_survives_checkpoints_and_restarts() {
        let dir = std::env::temp_dir().join(format!("fnd-replsink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let open = || {
            let sink = LogSink::open(&dir.join("j.log"), 16, Policy { bytes: u64::MAX, batches: 3 }, || Ok(Vec::new())).unwrap();
            let cfg = replicator::Config::new("127.0.0.1:1", [0; 32], uno_repl::sign::NodeKey::from_seed(&[1; 32]), [0; 32], "t");
            // No `start()`: the chain and the head file are what is under test, not the link.
            MemStore::with_sink(ReplSink::with_copy(HostSink::Log(sink), cfg, &dir, None).unwrap()).unwrap()
        };
        let mut expected = (0u64, GENESIS);
        let step = |expected: &mut (u64, Hash), key: &str| {
            let b = encode_writes("", NO_POS, &[Write::Put { key: key.into(), value: b"v".to_vec() }]);
            expected.0 += 1;
            expected.1 = chain::batch_hash(&expected.1, expected.0, "", &b);
        };
        let (s, n) = open();
        assert_eq!(n, 0);
        for i in 0..10 {
            let k = format!("k{i}");
            s.put(&k, b"v").unwrap();
            s.sync(s.watermark()).unwrap();
            step(&mut expected, &k);
        }
        assert_eq!(s.sink().chain_head(), expected);
        let head_file = std::fs::read_to_string(dir.join("repl.head")).expect("repl.head written at a checkpoint");
        let saved: u64 = head_file.split_whitespace().next().unwrap().parse().unwrap();
        assert!(saved >= 3 && saved <= 10, "{head_file}");
        drop(s);
        // Restart: the snapshot covers the batches up to the checkpoint, replay yields the rest.
        let (s, n) = open();
        assert!(n < 10, "replayed {n} batches: the checkpoint should have cut the replay");
        assert_eq!(s.sink().chain_head(), expected, "the chain continues from repl.head over the replayed tail");
        assert_eq!(s.get("k0").unwrap().unwrap().0, b"v");
        s.put("k10", b"v").unwrap();
        step(&mut expected, "k10");
        assert_eq!(s.sink().chain_head(), expected);
        drop(s);
        // A head file behind the snapshot cannot be continued: refused loudly, not silently forked.
        std::fs::write(dir.join("repl.head"), format!("1 {}\n", uno_repl::sign::hex(&[7; 32]))).unwrap();
        let sink = LogSink::open(&dir.join("j.log"), 16, Policy { bytes: u64::MAX, batches: 3 }, || Ok(Vec::new())).unwrap();
        let cfg = replicator::Config::new("127.0.0.1:1", [0; 32], uno_repl::sign::NodeKey::from_seed(&[1; 32]), [0; 32], "t");
        let err = MemStore::with_sink(ReplSink::with_copy(HostSink::Log(sink), cfg, &dir, None).unwrap()).err().expect("must refuse");
        assert!(err.0.contains("chain head"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A journal in memory whose `restarted()` keeps only what was flushed (a crash).
    struct Mem(Arc<uno_guardian::MemSink>);
    impl RingPressure for Mem {}
    impl JournalSink for Mem {
        fn append(&self, b: &[u8]) -> StoreResult<Lsn> {
            self.0.append(b)
        }
        fn flush(&self, lsn: Lsn) -> StoreResult<()> {
            self.0.flush(lsn)
        }
        fn replay(&self) -> StoreResult<Replay<'_>> {
            self.0.replay()
        }
        fn snapshot(&self) -> StoreResult<Option<(Lsn, Vec<u8>)>> {
            self.0.snapshot()
        }
        fn checkpoint(&self, snapshot: &[u8], upto: Lsn) -> StoreResult<()> {
            self.0.checkpoint(snapshot, upto)
        }
    }

    /// The node's MEDIUM-4 of review 11.11 on host N: a batch reaches the replicator (and so the
    /// keeper) only once the journal has it on the disk — a crash before the flush takes it from
    /// both, and the keeper is never ahead of the node (`Fatal::Ahead`).
    #[test]
    fn the_replicator_gets_a_batch_once_it_is_on_the_disk() {
        let dir = std::env::temp_dir().join(format!("fnd-replsink-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sink = Arc::new(uno_guardian::MemSink::new());
        let cfg = replicator::Config::new("127.0.0.1:1", [0; 32], uno_repl::sign::NodeKey::from_seed(&[1; 32]), [0; 32], "t");
        let rs = ReplSink::with_copy(Mem(sink.clone()), cfg, &dir, None).unwrap();
        rs.start();
        let r = rs.copy().unwrap().clone();
        let b = |k: &str| encode_writes("a:main", NO_POS, &[Write::Put { key: k.into(), value: b"v".to_vec() }]);
        assert_eq!(rs.append(&b("one")).unwrap(), 1);
        assert_eq!(take_last_lsn(), 1, "the request waits for its batch");
        assert_eq!((r.last(), rs.held()), (0, 1), "appended, not durable: not sent");
        rs.flush(1).unwrap();
        assert_eq!((r.last(), rs.held()), (1, 0));
        // two appended, one flushed
        rs.append(&b("two")).unwrap();
        rs.append(&b("three")).unwrap();
        rs.flush(2).unwrap();
        assert_eq!((r.last(), rs.held()), (2, 1));
        // a checkpoint has everything up to it on the disk
        rs.checkpoint(b"view", 3).unwrap();
        assert_eq!((r.last(), rs.held()), (3, 0));
        // a crash before the flush: the batch is gone from the journal, and the keeper never had it
        rs.append(&b("four")).unwrap();
        assert_eq!((r.last(), rs.held()), (3, 1));
        let after = sink.restarted();
        assert_eq!(after.replay().unwrap().count(), 0, "the journal after the crash ends at the checkpoint (3)");
        assert_eq!(after.snapshot().unwrap().map(|(l, _)| l), Some(3));
        assert_eq!(rs.chain_head().0, 4);
        drop(rs);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn space_from_batch_header() {
        let b = uno_guardian::batch::encode_writes("bank:main", 3, &[]);
        assert_eq!(space_of_batch(&b), "bank:main");
        assert_eq!(space_of_batch(b"xx"), "");
        assert_eq!(space_of_batch(&uno_guardian::batch::encode_writes("", uno_guardian::batch::NO_POS, &[])), "");
    }
}
