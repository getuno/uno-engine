// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A new node from the copy keeper's copy (M1_SPEC §14 "node loss", §13.6 "corrupt journal →
//! copy"): `FND_RESTORE=<copy>` fills an EMPTY state directory and journal from the records the
//! keeper holds, then host N starts as usual — same spaces, same heads `(pos, hash)`, same chain,
//! so the copy continues on the same keeper stream (the keeper sees its own head, `synced`).
//!
//! `<copy>` is either the stream's directory (`copy.NNNNNN.log` segments, e.g. fetched from R2
//! or the keeper's disk), one file `uno-repl-recv export --format copy` wrote, or the word
//! `keeper`: the copy is fetched over the link from the keeper `FND_REPL` names (its key file,
//! stream) into `<state>/restore.fetch.copy` first — no file to carry, no R2. Same record format
//! in every case (chain hash, node signature, CRC per batch).
//!
//! Order of work:
//! 1. Refuse unless the state is empty (`store.log`, `repl.head`, the journal file): a restore
//!    never overwrites. A state restored earlier (`restore.done`) is just opened — the variable
//!    may stay set; one left by an interrupted restore (`restore.partial`) is refused with what
//!    to delete.
//! 2. Verify the whole copy first: dense LSNs from 1, CRC, the hash chain and EVERY node
//!    signature with this node's own key (`REPL_NODE_KEY` from `FND_REPL_KEY_FILE`) and stream
//!    (`FND_REPL_STREAM`). Anything off — a flipped byte, a record re-signed by another key, a
//!    record of another stream, a gap — and nothing is written.
//! 3. Commit every batch through the normal store (`MemStore::restore_batch` over the same
//!    `HostSink` and the chain-tracking [`ReplSink`]): the journal gets the batches in order,
//!    checkpoints happen when the sink asks (`repl.head` follows them), so a copy larger than
//!    the `uno-store-log` ring still fits.
//! 4. The chain head the node computed must equal the copy's last record; then `restore.done`.
//!
//! A copy that starts from a seed (the keeper was re-seeded with the node's checkpoint, `uno-repl`
//! SEED): the seed's view snapshot (signed by the node, as of chain `(lsn, hash)`) becomes the
//! new journal's first checkpoint (`MemStore::seed`, `repl.head` = that point), then the records
//! after it are committed as above. That needs a journal with checkpoints (`log:` / `pdsim:`):
//! the plain `store.log` cannot hold a snapshot, so a seeded copy is refused for it.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use uno_guardian::{MemStore, Store};
use uno_repl::chain::Hash;
use uno_repl::copy;
use uno_repl::sign::{NodePub, hex};

use crate::filestore::HostSink;
use crate::replsink::{ReplSink, space_of_batch};

const DONE: &str = "restore.done";
const PARTIAL: &str = "restore.partial";
/// The copy fetched from the keeper (`FND_RESTORE=keeper`), kept after the restore for an audit
/// (not state: a refused restore leaves it behind and the next attempt overwrites it).
const FETCHED: &str = "restore.fetch.copy";

/// What to restore from and how to check it.
#[derive(Clone, Debug)]
pub struct Spec {
    pub from: PathBuf,
    pub stream: String,
    pub node_pub: NodePub,
    /// `FND_RESTORE=keeper`: fetch the copy from this keeper first (`from` is then the file it
    /// is written to).
    pub fetch: Option<Fetch>,
}

/// Where a copy is fetched from over the link.
#[derive(Clone)]
pub struct Fetch {
    pub addr: String,
    pub psk: [u8; 32],
    pub timeout: Duration,
}

impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fetch({})", self.addr)
    }
}

/// `FND_RESTORE` → the spec: the node's public key from `FND_REPL_KEY_FILE` (`REPL_NODE_KEY`,
/// or `REPL_NODE_PUB` when only the public half is at hand), the stream from `FND_REPL_STREAM`.
pub fn spec_from_env() -> Result<Option<Spec>, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let Some(from) = env("FND_RESTORE") else { return Ok(None) };
    let file = env("FND_REPL_KEY_FILE").ok_or("FND_RESTORE is set: FND_REPL_KEY_FILE is required (the node key the copy is signed with)")?;
    let keys = uno_repl::recv::env_file(Path::new(&file)).map_err(|e| format!("{file}: {e}"))?;
    let get = |k: &str| keys.get(k).cloned().or_else(|| env(k));
    let node_pub = match (get("REPL_NODE_KEY"), get("REPL_NODE_PUB")) {
        (Some(seed), _) => uno_repl::sign::NodeKey::from_seed(&uno_repl::sign::unhex::<32>(&seed).ok_or("REPL_NODE_KEY: want 32 bytes hex")?).public(),
        (None, Some(p)) => uno_repl::sign::unhex::<32>(&p).ok_or("REPL_NODE_PUB: want 32 bytes hex")?,
        (None, None) => return Err(format!("{file}: REPL_NODE_KEY (or REPL_NODE_PUB) missing")),
    };
    let stream = env("FND_REPL_STREAM").unwrap_or_else(|| "fnd-n".into());
    if from == "keeper" {
        let addr = env("FND_REPL").ok_or("FND_RESTORE=keeper: FND_REPL (the keeper's address) is required")?;
        let psk = uno_repl::sign::unhex::<32>(&get("REPL_PSK").ok_or_else(|| format!("{file}: REPL_PSK missing"))?).ok_or("REPL_PSK: want 32 bytes hex")?;
        let timeout = Duration::from_secs(env("FND_RESTORE_TIMEOUT_S").and_then(|v| v.parse().ok()).unwrap_or(60));
        let state = env("FND_STATE").unwrap_or_else(|| "state".into());
        return Ok(Some(Spec { from: PathBuf::from(state).join(FETCHED), stream, node_pub, fetch: Some(Fetch { addr, psk, timeout }) }));
    }
    Ok(Some(Spec { from: PathBuf::from(from), stream, node_pub, fetch: None }))
}

/// What a restore did.
#[derive(Clone, Debug)]
#[allow(dead_code)] // what the log line says, for callers that want it
pub struct Restored {
    pub batches: u64,
    pub bytes: u64,
    pub last: u64,
    pub head: Hash,
    pub verify_ms: u128,
    pub write_ms: u128,
}

/// The files that hold a node's state for `FND_STORE=store` (the journal file for `log:` /
/// `pdsim:`).
fn state_files(dir: &Path, store: &str) -> Vec<PathBuf> {
    let mut v = vec![dir.join("store.log"), dir.join("repl.head")];
    if let Some((_, p)) = store.split_once(':') {
        v.push(PathBuf::from(p));
    }
    v
}

fn non_empty(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
}

/// Restores into `dir` (and the journal of `store`) if it is empty; `Ok(None)`: restored before
/// (`restore.done`), nothing to do. `open` builds the journal sink as a normal start would.
pub fn run(dir: &Path, store: &str, spec: &Spec, open: impl FnOnce() -> Result<HostSink, String>) -> Result<Option<Restored>, String> {
    let done = dir.join(DONE);
    if done.exists() {
        eprintln!("[fnd] FND_RESTORE: {} says this state was restored already; opening it as is", done.display());
        return Ok(None);
    }
    let partial = dir.join(PARTIAL);
    let files = state_files(dir, store);
    if partial.exists() {
        let list: Vec<String> = files.iter().chain([&partial]).map(|p| p.display().to_string()).collect();
        return Err(format!("FND_RESTORE: an earlier restore into {} was interrupted; delete {} and start again", dir.display(), list.join(", ")));
    }
    if let Some(p) = files.iter().find(|p| non_empty(p)) {
        return Err(format!("FND_RESTORE: {} exists — the state is not empty and a restore never overwrites; unset FND_RESTORE, or move the old state away first", p.display()));
    }

    // 0. Over the link: the copy comes from the keeper into the (empty) state directory first.
    if let Some(f) = &spec.fetch {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let t = Instant::now();
        let mut out = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&spec.from).map_err(|e| format!("{}: {e}", spec.from.display()))?);
        let got = uno_repl::fetch::fetch(&f.addr, &f.psk, &spec.stream, &spec.node_pub, 0, f.timeout, &mut out).map_err(|e| format!("FND_RESTORE=keeper: {}: {e}", f.addr))?;
        std::io::Write::flush(&mut out).and_then(|_| out.get_ref().sync_all()).map_err(|e| format!("{}: {e}", spec.from.display()))?;
        eprintln!(
            "[fnd] FND_RESTORE=keeper: {} records{} ({} KiB) fetched from {} in {} ms; the copy ends at lsn {} {}",
            got.records,
            got.seed.map(|l| format!(" after a seed at lsn {l}")).unwrap_or_default(),
            got.bytes / 1024,
            f.addr,
            t.elapsed().as_millis(),
            got.last,
            hex(&got.head)
        );
    }

    // 1. The whole copy verifies, or nothing is written.
    let t0 = Instant::now();
    let from = &spec.from;
    let sources = copy::source_files(from).map_err(|e| format!("FND_RESTORE={}: {e}", from.display()))?;
    let scan = copy::scan_files(&sources, Some((&spec.stream, &spec.node_pub))).map_err(|e| format!("FND_RESTORE={}: {e}", from.display()))?;
    if let Some(cut) = &scan.cut {
        return Err(format!(
            "FND_RESTORE={}: the copy does not verify after lsn {} ({cut}); refusing to restore from it — it is damaged, or not signed by this node ({}) for stream {}",
            from.display(),
            scan.last,
            hex(&spec.node_pub),
            spec.stream
        ));
    }
    if scan.records == 0 && scan.seed.is_none() {
        return Err(format!("FND_RESTORE={}: the copy holds no batches", from.display()));
    }
    let seed = match scan.seed {
        None => None,
        Some(_) if !store.contains(':') => {
            return Err(format!(
                "FND_RESTORE={}: the copy starts from a seed (the keeper was re-seeded at lsn {}); restoring it needs a journal with checkpoints — FND_STORE=log:<file> or pdsim:<file>, not the plain store.log",
                from.display(),
                scan.seed.map(|(l, _)| l).unwrap_or(0)
            ));
        }
        Some((lsn, hash)) => {
            let seed = copy::seed_in(&sources).map_err(|e| format!("FND_RESTORE={}: seed: {e}", from.display()))?.ok_or_else(|| format!("FND_RESTORE={}: the seed record could not be read back", from.display()))?;
            if (seed.lsn, seed.hash) != (lsn, hash) {
                return Err(format!("FND_RESTORE={}: the copy changed while it was read (seed)", from.display()));
            }
            Some(seed)
        }
    };
    let verify_ms = t0.elapsed().as_millis();

    // 2. Through the normal store, so the journal, its checkpoints and repl.head come out as a
    //    running node writes them.
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    uno_repl::recv::write_private(&partial, format!("from {}\n", from.display()).as_bytes()).map_err(|e| format!("{}: {e}", partial.display()))?;
    let t1 = Instant::now();
    if let Some(seed) = &seed {
        // The chain is known from the seed: `repl.head` says so before the store is opened.
        ReplSink::<HostSink>::write_seed_head(dir, seed.lsn, &seed.hash)?;
    }
    let sink = ReplSink::tracking(open()?, dir)?;
    let (store, n) = MemStore::with_sink(sink).map_err(|e| format!("FND_RESTORE: {e}"))?;
    if n != 0 {
        return Err(format!("FND_RESTORE: the new journal is not empty ({n} batches)"));
    }
    if let Some(seed) = &seed {
        if store.watermark() != 0 {
            return Err(format!("FND_RESTORE: the new journal is not empty (at batch {})", store.watermark()));
        }
        store.seed(&seed.snapshot, seed.lsn).map_err(|e| format!("FND_RESTORE: seed at lsn {}: {e}", seed.lsn))?;
        eprintln!("[fnd] FND_RESTORE: the copy starts from a seed at lsn {} ({} KiB of view): restored as the first checkpoint", seed.lsn, seed.total / 1024);
    }
    let (mut count, mut bytes) = (0u64, 0u64);
    for rec in copy::records_in(sources) {
        if rec.space != space_of_batch(&rec.batch) {
            return Err(format!("FND_RESTORE: lsn {}: the record's space {:?} is not its batch's", rec.lsn, rec.space));
        }
        let lsn = store.restore_batch(&rec.batch).map_err(|e| format!("FND_RESTORE: lsn {}: {e}", rec.lsn))?;
        if lsn != rec.lsn {
            return Err(format!("FND_RESTORE: the copy's lsn {} became journal batch {lsn}", rec.lsn));
        }
        count += 1;
        bytes += rec.batch.len() as u64;
        if count % 256 == 0 {
            // Durable, and a checkpoint when the sink asks for one.
            store.sync(lsn).map_err(|e| format!("FND_RESTORE: lsn {lsn}: {e}"))?;
        }
    }
    store.sync(store.watermark()).map_err(|e| format!("FND_RESTORE: {e}"))?;
    let (last, head) = store.sink().chain_head();
    if count != scan.records || (last, head) != (scan.last, scan.head) {
        return Err(format!(
            "FND_RESTORE: the copy changed while it was read: verified {} batches up to {} {}, wrote {count} up to {last} {}",
            scan.records,
            scan.last,
            hex(&scan.head),
            hex(&head)
        ));
    }
    drop(store);
    let write_ms = t1.elapsed().as_millis();

    // 3. Done: later starts open the state as is.
    uno_repl::recv::write_private(&done, format!("{last} {}\nfrom {}\n", hex(&head), from.display()).as_bytes()).map_err(|e| format!("{}: {e}", done.display()))?;
    std::fs::remove_file(&partial).map_err(|e| format!("{}: {e}", partial.display()))?;
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| format!("{}: {e}", dir.display()))?;
    eprintln!(
        "[fnd] FND_RESTORE: {count} batches ({} KiB) from {} — verified in {verify_ms} ms (chain + every signature), written in {write_ms} ms; chain head lsn {last} {}",
        bytes / 1024,
        from.display(),
        hex(&head)
    );
    Ok(Some(Restored { batches: count, bytes, last, head, verify_ms, write_ms }))
}
