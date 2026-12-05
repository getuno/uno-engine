// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Uno Foundation host (N): the guardian (`uno-guardian`) behind an HTTP/1.1 server (hyper on
//! tokio, as `spark-serve`), its store in memory with an append-only file, ops and `/v1/run`
//! code on Spark. Commits are appended to the file as one line each; answers wait for the fsync
//! that covers them, one fsync for every commit that queued meanwhile (group commit).
//!
//! Environment:
//! - `FND_ADDR` — listen address, default `127.0.0.1:8790`;
//! - `FND_STATE` — state directory (`store.log`), default `./fnd-state`;
//! - `FND_STORE` — `file` (default): `<state>/store.log`, one JSON line per commit;
//!   `log:<path>`: `uno-store-log`, the Storage PD's on-disk format, on a preallocated file of
//!   `FND_STORE_SIZE` MiB (default 1024), formatted on first use with `store.log` copied in;
//!   `pdsim:<path>`: the Storage PD itself (`uno-storage-pd`, the code that runs on seL4) on its
//!   native harness in this process, over such a file — the Guardian speaks `fnd-log` to it;
//! - `FND_ROOT_PUBKEY` — hex ed25519 public key tickets are signed with (`uno-ticket keygen`);
//! - `FND_PUBLIC_URL` — base URL clients use (without `/v1`); default: from `Host`;
//! - `FND_RUNNER` — `jsrun` (default): ops and `/v1/run` code in-process on boa (`uno-jsrun`),
//!   the code's `fetch` to `api` answered in-process; `spark`: both on Spark `/v1/run` (the code
//!   must then reach the guardian over the network); `cell:<fnd-oprun.wasm|.cwasm>`: every op
//!   in a cell of its own — a fresh instance of the op module (guest/fnd-oprun, built by
//!   `scripts/fnd-oprun-build.sh`) in the Spark runtime with the op's input and nothing else
//!   (`cell.rs`; `/v1/run` code stays in-process). Budgets of one op: `FND_CELL_CPU_MS` (100),
//!   `FND_CELL_WALL_MS` (500), `FND_CELL_MEM_MIB` (128);
//! - `FND_OP_INSTRUCTIONS`, `FND_RUN_INSTRUCTIONS` — boa instruction budgets (jsrun, cell);
//! - `FND_SPARK_API` — Spark API, default `https://api.spark.uno4.me` (spark);
//! - `FND_SPARK_TOKEN_FILE` — env file with `UNO_SPARK_TOKEN=…`, never logged (spark);
//! - `FND_POLICY` — `native` (default): Biscuit + Cedar in-process, one engine for all spaces;
//!   `wasm:<path to uno_policy.wasm>`: the policy module in Wasmtime as the guardian PD runs it —
//!   one instance per space (nothing shared between spaces), a memory ceiling per instance
//!   (`FND_POLICY_MAX_MIB`, default 128), a trap denies that one call;
//!   `FND_POLICY_SPACES` — instances kept (LRU, default 64).
//! - `FND_REPL` — address of the copy keeper (`uno-repl-recv`); set, every batch is copied there
//!   and a request is answered only after the keeper's ACK (M1_SPEC §14, `replsink.rs`);
//! - `FND_REPL_KEY_FILE` — env file (0600) with `REPL_PSK` (link key, hex), `REPL_NODE_KEY`
//!   (this node's ed25519 seed, hex) and `REPL_KEEPER_PUB` (the keeper's public key, hex);
//! - `FND_REPL_STREAM` — the stream name at the keeper, default `fnd-n`;
//! - `FND_REPL_TIMEOUT_MS` — how long to wait for the ACK, default 1000;
//! - `FND_REPL_POLICY` — `strict` (default): no ACK in time → `503 copy_unavailable` +
//!   `Retry-After` (the write is on this node; a retry with the same id is safe); `degrade`:
//!   answer anyway with `x-uno-durability: node`, never stall on a full window: what overflows
//!   is re-sent from the journal when the keeper is back (`store.log` by line, `uno-store-log` —
//!   `log:` and `pdsim:` — by walking its segments). Checkpoints wait while the keeper lags, so
//!   the journal keeps what it needs, until the journal's ring is 3/4 full;
//! - `FND_REPL_SEED` — `auto` (default): a keeper whose copy fell behind what the journal still
//!   holds (its batches were folded into a checkpoint — it was away for long, or restored from an
//!   old backup) is re-seeded with the newest checkpoint's view snapshot and continues from
//!   there (the keeper keeps the old copy in `stale-<time>/`); `never`: the copy fails instead
//!   and an operator decides;
//! - `FND_REPL_WINDOW` — batches the copy may lag behind before writes wait (default 4096). In
//!   `strict` a write that finds the window full waits up to `FND_REPL_TIMEOUT_MS` before the
//!   store sees it, then gets `503 copy_unavailable` + `Retry-After` with nothing written; the
//!   node never turns read-only for the copy, writes resume when the keeper is back;
//! - `FND_RESTORE` — a new node from the keeper's copy: `<path>` is the stream's directory
//!   (`copy.NNNNNN.log`, e.g. from R2 or the keeper's disk), one file written by
//!   `uno-repl-recv export --format copy`, or the word `keeper`: the copy is fetched over the
//!   link from the keeper `FND_REPL` names (its key file and stream; `FND_RESTORE_TIMEOUT_S`,
//!   default 60) into `<state>/restore.fetch.copy` first. Only into an EMPTY state (`FND_STATE`, and the journal
//!   file of `FND_STORE`); the whole copy is verified first — chain, CRCs and every signature
//!   with this node's key (`REPL_NODE_KEY` in `FND_REPL_KEY_FILE`) for `FND_REPL_STREAM` — and a
//!   damaged or foreign copy is refused before anything is written. Then every batch is
//!   committed through the store as `FND_STORE` names it (checkpoints included) and the node
//!   starts as usual; with `FND_REPL` set it continues the same stream on the keeper. A copy
//!   that starts from a seed (the keeper was re-seeded) restores the seed's snapshot first and
//!   needs a journal with checkpoints (`log:` / `pdsim:`, not the plain `store.log`). Marks:
//!   `<state>/restore.done` (later starts open the state as is, the variable may stay),
//!   `<state>/restore.partial` (interrupted: delete the state and run again).
//! - `FND_SERVICE_TOKEN_FILE` — the gateway's service token (file 0600/0400): turns on the
//!   internal entry `/internal/kv/...` (the KV contract of the gateway, over the KV view) and
//!   `/internal/space/...` (host calls `space.*` of cells). Unset: those paths answer 404;
//! - `FND_ROOT_KEY_FILE` — the root private key in hex (file 0600/0400), to mint per-call service
//!   tickets for `space.*` calls without a user's ticket. Unset: such calls are refused;
//! - `FND_KV_BYTES`, `FND_KV_VALUE_MAX`, `FND_KV_NAMESPACES` — KV limits of the internal entry
//!   (default: Free, 100 MiB, 64 KiB, 10).
//!
//! Like the Spark cell (guest/uno-guardian-cell), answers carry `x-run-console` (JSON list of the
//! `console.*` lines of the code run by the request) when there were any.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::TcpListener;
use uno_foundation_serve::{BoxPolicy, Served, cell, filestore, replsink, spark};
use uno_guardian::internal::InternalConfig;
use uno_guardian::kv::KvLimits;
use uno_guardian::{Config, Guardian, OpRunner, RowRules, SystemClock, TicketCache, Upstream};
use uno_jsrun::{JsOps, JsUpstream, Limits};

/// `FND_POLICY`: the native engine, or the policy module with an instance per space.
fn policy_engine(root_hex: &str, root: uno_guardian::biscuit_auth::PublicKey) -> Result<BoxPolicy, String> {
    let spec = env("FND_POLICY", "native");
    if spec == "native" {
        eprintln!("[fnd] policy: native (one engine for all spaces)");
        return Ok(Box::new(TicketCache::new(RowRules::new(uno_guardian::NativePolicy::new(root)))));
    }
    let Some(path) = spec.strip_prefix("wasm:") else { return Err(format!("FND_POLICY={spec}: want native or wasm:<path>")) };
    let wasm = std::fs::read(path).map_err(|e| format!("FND_POLICY: {path}: {e}"))?;
    let num = |k: &str, d: usize| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let opts = uno_policy_host::Options { max_spaces: num("FND_POLICY_SPACES", 64), max_memory: num("FND_POLICY_MAX_MIB", 128) << 20, ..Default::default() };
    eprintln!("[fnd] policy: wasm {path} (an instance per space, up to {} kept, {} MiB each)", opts.max_spaces, opts.max_memory >> 20);
    let host = uno_policy_host::PolicyHost::from_wasm(&wasm, root_hex, opts)?;
    Ok(Box::new(TicketCache::new(RowRules::new(host.policy()))))
}

fn env(k: &str, default: &str) -> String {
    std::env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

/// A secret from a file only its owner reads (0600 or 0400), never from the environment.
fn secret_file(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mode = m.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!("{}: mode {mode:04o}; a secret file must be 0600 or 0400", path.display()));
    }
    Ok(std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?.trim().to_string())
}

fn internal() -> Result<Option<InternalConfig>, String> {
    let Ok(p) = std::env::var("FND_SERVICE_TOKEN_FILE") else { return Ok(None) };
    if p.is_empty() {
        return Ok(None);
    }
    let token = secret_file(Path::new(&p))?;
    let key = match std::env::var("FND_ROOT_KEY_FILE") {
        Ok(k) if !k.is_empty() => Some(uno_guardian::ticket::parse_private_key(&secret_file(Path::new(&k))?)?),
        _ => None,
    };
    let d = KvLimits::default();
    let num = |k: &str, dflt: u64| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(dflt);
    let kv = KvLimits { bytes: num("FND_KV_BYTES", d.bytes), value_max: num("FND_KV_VALUE_MAX", d.value_max as u64) as usize, namespaces: num("FND_KV_NAMESPACES", d.namespaces as u64) as usize, local: false };
    eprintln!(
        "[fnd] internal entry on: /internal/kv ({} bytes, {} a value, {} namespaces), /internal/space ({})",
        kv.bytes,
        kv.value_max,
        kv.namespaces,
        if key.is_some() { "service tickets on" } else { "no root key: user tickets only" }
    );
    Ok(Some(InternalConfig::new(&token, kv, key)?))
}

fn build() -> Result<(Served, String), String> {
    let root_hex = std::env::var("FND_ROOT_PUBKEY").map_err(|_| "set FND_ROOT_PUBKEY (uno-ticket keygen prints it)")?;
    let root = uno_guardian::ticket::parse_public_key(&root_hex)?;
    let policy = policy_engine(&root_hex, root)?;
    let state = PathBuf::from(env("FND_STATE", "fnd-state"));
    let (store, n) = filestore::open_with(&state, &env("FND_STORE", "file"))?;
    let budget = |k: &str, base: Limits| match std::env::var(k).ok().and_then(|v| v.parse().ok()) {
        Some(n) => Limits { instructions: n, ..base },
        None => base,
    };
    let runner_spec = env("FND_RUNNER", "jsrun");
    let (runner, upstream): (Box<dyn OpRunner + Send + Sync>, Box<dyn Upstream + Send + Sync>) = match runner_spec.as_str() {
        "jsrun" => {
            eprintln!("[fnd] state {} ({n} batches replayed), runner jsrun (in-process boa)", state.display());
            (Box::new(JsOps { limits: budget("FND_OP_INSTRUCTIONS", Limits::OP) }), Box::new(JsUpstream { limits: budget("FND_RUN_INSTRUCTIONS", Limits::RUN) }))
        }
        "spark" => {
            let api = env("FND_SPARK_API", "https://api.spark.uno4.me");
            let token = match std::env::var("FND_SPARK_TOKEN_FILE") {
                Ok(p) if !p.is_empty() => Some(spark::token_from_env_file(&p)?),
                _ => None,
            };
            eprintln!(
                "[fnd] state {} ({n} batches replayed), runner spark {api} ({})",
                state.display(),
                if token.is_some() { "token loaded" } else { "no token: ops and /v1/run answer 503" }
            );
            let spark = Arc::new(spark::Spark::new(&api, token));
            (Box::new(spark.clone()), Box::new(spark))
        }
        s if s.starts_with("cell:") => {
            let num = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
            let limits = spark_proto::InvokeLimits {
                cpu_us: num("FND_CELL_CPU_MS", cell::CellOps::LIMITS.cpu_us / 1000) * 1000,
                wall_us: num("FND_CELL_WALL_MS", cell::CellOps::LIMITS.wall_us / 1000) * 1000,
                mem_bytes: num("FND_CELL_MEM_MIB", cell::CellOps::LIMITS.mem_bytes >> 20) << 20,
            };
            let instructions = std::env::var("FND_OP_INSTRUCTIONS").ok().and_then(|v| v.parse().ok());
            let ops = cell::CellOps::open(Path::new(&s[5..]), limits.clone(), instructions)?;
            eprintln!(
                "[fnd] state {} ({n} batches replayed), runner cell: every op in its own cell (CPU {} ms, wall {} ms, {} MiB); /v1/run code in-process",
                state.display(),
                limits.cpu_us / 1000,
                limits.wall_us / 1000,
                limits.mem_bytes >> 20
            );
            (Box::new(ops), Box::new(JsUpstream { limits: budget("FND_RUN_INSTRUCTIONS", Limits::RUN) }))
        }
        other => return Err(format!("FND_RUNNER={other}: want jsrun, spark or cell:<fnd-oprun.wasm>")),
    };
    let public_url = std::env::var("FND_PUBLIC_URL").ok().filter(|v| !v.is_empty());
    let copy = replsink::config_from_env()?.map(|(_, p)| p);
    if let Some(p) = &copy {
        eprintln!(
            "[fnd] copy keeper {} stream {}: journal at lsn {}, policy {}, timeout {} ms",
            p.addr,
            p.stream,
            store.sink().copy().map(|r| r.last()).unwrap_or(0),
            if p.strict { "strict (503 copy_unavailable without the ACK)" } else { "degrade (x-uno-durability: node)" },
            p.timeout.as_millis()
        );
    }
    let g = Guardian::with_policy(store, runner, upstream, SystemClock, Config { root, public_url }, policy);
    Ok((Served { g, internal: internal()?, copy }, env("FND_ADDR", "127.0.0.1:8790")))
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let (s, addr) = match build() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("[fnd] {e}");
            std::process::exit(2);
        }
    };
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[fnd] bind {addr}: {e}");
            std::process::exit(2);
        }
    };
    eprintln!("[fnd] listening on http://{addr}");
    uno_foundation_serve::serve(listener, Arc::new(s), async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    eprintln!("[fnd] stopped");
}
