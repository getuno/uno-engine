// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The copy keeper (M1_SPEC §14, §16.2 p. 2): the neighbour that holds a synchronous copy of a
//! node's journal and acknowledges only after `fdatasync`.
//!
//! ```text
//! uno-repl-recv keygen                       print a fresh ed25519 seed and its public key
//! uno-repl-recv psk                          print a fresh 32-byte link key (hex)
//! uno-repl-recv serve  --dir D --addr A --key-file F [--read-timeout S] [--quiet] [--no-seed]
//!                                                     [--max-bytes N[K|M|G|T]] [--keep-stale N]
//!                                                     [--history] [--history-dir H]
//!                                                     [--marks] [--marks-min-mib N] [--keep-trimmed N]
//!                                                     [--scrub-mbps N] [--scrub-every-hours H]
//!                                                     [--scrub-delay-secs S]
//!                                            --no-seed: refuse a node re-seeding a copy that fell
//!                                            behind its checkpoints (the old copy is then kept as is)
//!                                            --max-bytes: the copies take this much disk and no more;
//!                                            past it a batch gets NACK Store and nothing is written
//!                                            --keep-stale: copies replaced by a re-seed kept in
//!                                            stale-*/ (default 1, the newest; older ones removed)
//!                                            --history: also keep the history of every space, from
//!                                            genesis, across re-seeds (docs/M6.md), in
//!                                            <D>/<stream>/history/ (counted in --max-bytes);
//!                                            --history-dir H: in <H>/<stream>/ instead (another
//!                                            disk, outside D; not counted)
//!                                            --marks: take the node's checkpoint marks (docs/M6.md,
//!                                            M6b): at each, the node's view is built from the copy
//!                                            and compared with the node's digest; with --history
//!                                            the copy is then cut to that view and the records
//!                                            after it, so it does not grow between re-seeds (the
//!                                            replaced files stay in trimmed-*/, the newest
//!                                            --keep-trimmed sets, default 1). Needs the node's
//!                                            data in memory while a view is built. A mark is
//!                                            worked on once the copy holds --marks-min-mib
//!                                            (default 16) beyond a view. Off: no mark is asked for
//!                                            --scrub-mbps: a stream opened from its segments'
//!                                            sidecars is read whole in the background, at most N
//!                                            MB/s (default 50; 0: no scrub) — CRCs, the chain,
//!                                            every node signature — --scrub-delay-secs after it
//!                                            opened (default 30), and every open stream again every
//!                                            --scrub-every-hours (default 24; 0: only after an
//!                                            open). Damage: a `SCRUB:` line in the log, and the
//!                                            copy is cut there (the node sends the rest again)
//! uno-repl-recv status --dir D [--stream S]  what each stream holds (scans the copy)
//! uno-repl-recv verify --dir D --stream S    chain, CRCs and every node signature (the pinned key)
//! uno-repl-recv export --dir D --stream S [--out PATH] [--format batches|copy]
//!                                            batches: the batches back to back; copy: the records
//!                                            (chain + node signatures) in one file — what a new
//!                                            node restores from (`FND_RESTORE=<file>` on host N)
//! uno-repl-recv closed --dir D --stream S    closed segments (never written again): what to archive
//! uno-repl-recv fetch  --addr A --key-file F --stream S --out PATH [--from N]
//!                                            the copy over the link from a running keeper, in the
//!                                            `copy` format (seed + records after N): what a new node
//!                                            restores from without a file or R2 (needs REPL_PSK and
//!                                            the node's key or public key in the key file)
//! uno-repl-recv history status --dir D [--stream S]
//!                                            what the history holds of each space, how far the copy
//!                                            is folded
//! uno-repl-recv history log --dir D --stream S --space X [--from N] [--limit M]
//!                                            entries of a space from position N (default 0, 100 of
//!                                            them), JSON as the node's `GET …/log` answers, from the
//!                                            history and the copy's records not folded yet
//! uno-repl-recv history verify --dir D --stream S [--space X] [--pos P --hash H]
//!                                            recomputes a space's chain from genesis (every space
//!                                            without --space): positions, links, hashes; says gaps
//!                                            and forks; with --pos/--hash (what the node's verify
//!                                            answered) also that the node's chain is this one.
//!                                            Exit status 1 unless every answer is ok
//! uno-repl-recv history fold --dir D --stream S [--open] [--from PATH]
//!                                            folds the copy's closed segments now (--open: the open
//!                                            one too — only with the keeper stopped); --from: another
//!                                            copy of the same node (a stale-*/ directory, an
//!                                            exported file) into the same history
//!                                            (all `history` commands take --history-dir H as `serve`)
//! ```
//!
//! `--key-file` is a `KEY=value` file (0600, never in git) with:
//! - `REPL_PSK`        — the 32-byte link key, hex, shared with the node;
//! - `REPL_KEEPER_KEY` — this keeper's ed25519 seed, hex (the node verifies ACKs with its public key);
//! - `REPL_NODE_PUB`   — comma-separated node public keys allowed to open a stream.
//! The same names are read from the environment when the file lacks them. Secrets are never printed.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use uno_repl::copy;
use uno_repl::history::{self, DirArchive};
use uno_repl::recv::{Config, HistoryConfig, Server, env_file};
use uno_repl::sign::{NodeKey, hex, unhex};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn die(msg: &str) -> ! {
    eprintln!("uno-repl-recv: {msg}");
    std::process::exit(2)
}

fn key_source(args: &[String]) -> impl Fn(&str) -> Option<String> {
    let file = arg(args, "--key-file").map(|p| env_file(Path::new(&p)).unwrap_or_else(|e| die(&format!("{p}: {e}"))));
    move |k: &str| file.as_ref().and_then(|m| m.get(k).cloned()).or_else(|| std::env::var(k).ok()).filter(|v| !v.is_empty())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let seed = uno_repl::link::random32().unwrap_or_else(|e| die(&e.to_string()));
            let k = NodeKey::from_seed(&seed);
            println!("# put the seed in a 0600 .env file (REPL_KEEPER_KEY for a keeper, REPL_NODE_KEY for a node); share only the public key");
            println!("seed={}", hex(&seed));
            println!("public={}", hex(&k.public()));
        }
        Some("psk") => {
            let k = uno_repl::link::random32().unwrap_or_else(|e| die(&e.to_string()));
            println!("REPL_PSK={}", hex(&k));
        }
        Some("serve") => {
            let dir = PathBuf::from(arg(&args, "--dir").unwrap_or_else(|| die("--dir is required")));
            let addr = arg(&args, "--addr").unwrap_or_else(|| "127.0.0.1:8791".into());
            let get = key_source(&args);
            let psk = unhex::<32>(&get("REPL_PSK").unwrap_or_else(|| die("REPL_PSK missing (uno-repl-recv psk)"))).unwrap_or_else(|| die("REPL_PSK: want 32 bytes hex"));
            let seed = unhex::<32>(&get("REPL_KEEPER_KEY").unwrap_or_else(|| die("REPL_KEEPER_KEY missing (uno-repl-recv keygen)"))).unwrap_or_else(|| die("REPL_KEEPER_KEY: want 32 bytes hex"));
            let allowed: Vec<[u8; 32]> = get("REPL_NODE_PUB")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| unhex::<32>(s).unwrap_or_else(|| die(&format!("REPL_NODE_PUB: {s}: want 32 bytes hex"))))
                .collect();
            let key = NodeKey::from_seed(&seed);
            let mut cfg = Config::new(psk, key.clone(), allowed.clone(), dir.clone());
            if let Some(s) = arg(&args, "--read-timeout").and_then(|s| s.parse().ok()) {
                cfg.read_timeout = Duration::from_secs(s);
            }
            cfg.quiet = flag(&args, "--quiet");
            cfg.seeds = !flag(&args, "--no-seed");
            cfg.max_bytes = arg(&args, "--max-bytes").map(|v| parse_bytes(&v).unwrap_or_else(|| die(&format!("--max-bytes {v}: want a number of bytes, K/M/G/T suffix allowed"))));
            if let Some(v) = arg(&args, "--keep-stale") {
                cfg.keep_stale = v.parse().unwrap_or_else(|_| die(&format!("--keep-stale {v}: want a number")));
            }
            if let Some(h) = arg(&args, "--history-dir").map(PathBuf::from) {
                if h.starts_with(&dir) {
                    die("--history-dir must be outside --dir (inside it, it would be taken for a stream)");
                }
                cfg.history = Some(HistoryConfig::in_dir(h));
            } else if flag(&args, "--history") {
                cfg.history = Some(HistoryConfig::local());
            }
            cfg.marks = flag(&args, "--marks");
            if let Some(v) = arg(&args, "--marks-min-mib") {
                cfg.marks_min_bytes = v.parse::<u64>().unwrap_or_else(|_| die(&format!("--marks-min-mib {v}: want a number"))) << 20;
            }
            if let Some(v) = arg(&args, "--keep-trimmed") {
                cfg.keep_trimmed = v.parse().unwrap_or_else(|_| die(&format!("--keep-trimmed {v}: want a number")));
            }
            if let Some(v) = arg(&args, "--scrub-mbps") {
                cfg.scrub_rate = v.parse::<u64>().unwrap_or_else(|_| die(&format!("--scrub-mbps {v}: want a number"))) * 1_000_000;
            }
            if let Some(v) = arg(&args, "--scrub-every-hours") {
                let h: u64 = v.parse().unwrap_or_else(|_| die(&format!("--scrub-every-hours {v}: want a number")));
                cfg.scrub_every = (h > 0).then(|| Duration::from_secs(h * 3600));
            }
            if let Some(v) = arg(&args, "--scrub-delay-secs") {
                cfg.scrub_delay = Duration::from_secs(v.parse().unwrap_or_else(|_| die(&format!("--scrub-delay-secs {v}: want a number"))));
            }
            let with_marks = match (cfg.marks, cfg.history.is_some()) {
                (false, _) => "",
                (true, true) => "; checkpoint marks taken: the copy is checked against the node's view and cut there",
                (true, false) => "; checkpoint marks taken: the copy is checked against the node's view (not cut: no --history)",
            };
            let with_history = match (&cfg.history, arg(&args, "--history-dir")) {
                (None, _) => String::new(),
                (Some(_), Some(h)) => format!("; histories in {h}"),
                (Some(_), None) => "; histories next to the copies".to_string(),
            };
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            let listener = TcpListener::bind(&addr).unwrap_or_else(|e| die(&format!("bind {addr}: {e}")));
            let with_scrub = match (cfg.scrub_rate, cfg.scrub_every) {
                (0, _) => "; no scrub".to_string(),
                (r, Some(e)) => format!("; scrub at {} MB/s after an open and every {} h", r / 1_000_000, e.as_secs() / 3600),
                (r, None) => format!("; scrub at {} MB/s after an open", r / 1_000_000),
            };
            let limit = cfg.max_bytes.map(|m| format!("; the copies may take {m} bytes")).unwrap_or_default();
            eprintln!("[repl-recv] listening on {addr}; keeper public key {}; {} node key(s) allowed; streams in {}{limit}{with_history}{with_marks}{with_scrub}", hex(&key.public()), allowed.len(), dir.display());
            let server = Server::new(cfg);
            let stop = AtomicBool::new(false);
            if let Err(e) = server.serve(listener, &stop) {
                die(&format!("serve: {e}"));
            }
        }
        Some("status") => {
            let dir = PathBuf::from(arg(&args, "--dir").unwrap_or_else(|| die("--dir is required")));
            let only = arg(&args, "--stream");
            let mut entries: Vec<_> = std::fs::read_dir(&dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display()))).flatten().filter(|e| e.path().is_dir()).collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let name = e.file_name().to_string_lossy().into_owned();
                if only.as_deref().is_some_and(|o| o != name) {
                    continue;
                }
                let s = copy::scan(&e.path(), None).unwrap_or_else(|err| die(&format!("{name}: {err}")));
                let pin = std::fs::read_to_string(e.path().join("node.pub")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "-".into());
                let seed = s.seed.map(|(l, _)| format!("\tseeded at lsn {l}")).unwrap_or_default();
                println!("{name}\tlsn {}\trecords {}\tbytes {}\tsegments {}\tnode {}\t{}{seed}", s.last, s.records, s.good_bytes, s.segments, pin, s.cut.map(|c| format!("TAIL CUT: {c}")).unwrap_or_else(|| "ok".into()));
            }
        }
        Some("verify") => {
            let dir = PathBuf::from(arg(&args, "--dir").unwrap_or_else(|| die("--dir is required")));
            let stream = arg(&args, "--stream").unwrap_or_else(|| die("--stream is required"));
            let pin = arg(&args, "--node-pub").or_else(|| std::fs::read_to_string(dir.join(&stream).join("node.pub")).ok().map(|s| s.trim().to_string())).unwrap_or_else(|| die("no node.pub pinned; pass --node-pub"));
            let pk = unhex::<32>(&pin).unwrap_or_else(|| die("node public key: want 32 bytes hex"));
            let s = copy::verify(&dir.join(&stream), &stream, &pk).unwrap_or_else(|e| die(&e.to_string()));
            match s.cut {
                None => println!("{stream}: ok — {} records in {} segment(s){}, lsn {}, head {}, every signature by {}", s.records, s.segments, s.seed.map(|(l, _)| format!(" after a seed at lsn {l}")).unwrap_or_default(), s.last, hex(&s.head), pin),
                Some(c) => {
                    println!("{stream}: FAILED after lsn {}: {c}", s.last);
                    std::process::exit(1);
                }
            }
        }
        Some("export") => {
            let dir = PathBuf::from(arg(&args, "--dir").unwrap_or_else(|| die("--dir is required")));
            let stream = arg(&args, "--stream").unwrap_or_else(|| die("--stream is required"));
            let path = dir.join(&stream);
            let format = arg(&args, "--format").unwrap_or_else(|| "batches".into());
            let write = |out: &mut dyn std::io::Write| -> std::io::Result<u64> {
                let mut out = std::io::BufWriter::with_capacity(1 << 20, out);
                let n = match format.as_str() {
                    "batches" => copy::export(&path, &mut out)?,
                    "copy" => copy::export_records(&path, &mut out)?,
                    other => die(&format!("--format {other}: want batches or copy")),
                };
                std::io::Write::flush(&mut out)?;
                Ok(n)
            };
            let n = match arg(&args, "--out") {
                Some(out) => {
                    let mut f = std::fs::File::create(&out).unwrap_or_else(|e| die(&format!("{out}: {e}")));
                    let n = write(&mut f).unwrap_or_else(|e| die(&e.to_string()));
                    f.sync_all().unwrap_or_else(|e| die(&format!("{out}: {e}")));
                    n
                }
                None => write(&mut std::io::stdout().lock()).unwrap_or_else(|e| die(&e.to_string())),
            };
            eprintln!("{stream}: {n} {} exported", if format == "copy" { "records" } else { "batches" });
        }
        Some("fetch") => {
            let addr = arg(&args, "--addr").unwrap_or_else(|| die("--addr is required"));
            let stream = arg(&args, "--stream").unwrap_or_else(|| die("--stream is required"));
            let out = arg(&args, "--out").unwrap_or_else(|| die("--out is required"));
            let from: u64 = arg(&args, "--from").map(|s| s.parse().unwrap_or_else(|_| die("--from: want a number"))).unwrap_or(0);
            let get = key_source(&args);
            let psk = unhex::<32>(&get("REPL_PSK").unwrap_or_else(|| die("REPL_PSK missing"))).unwrap_or_else(|| die("REPL_PSK: want 32 bytes hex"));
            let node_pub = match (get("REPL_NODE_KEY"), get("REPL_NODE_PUB")) {
                (Some(seed), _) => NodeKey::from_seed(&unhex::<32>(&seed).unwrap_or_else(|| die("REPL_NODE_KEY: want 32 bytes hex"))).public(),
                (None, Some(p)) => unhex::<32>(p.split(',').next().unwrap_or("").trim()).unwrap_or_else(|| die("REPL_NODE_PUB: want 32 bytes hex")),
                (None, None) => die("REPL_NODE_KEY or REPL_NODE_PUB missing"),
            };
            let mut f = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&out).unwrap_or_else(|e| die(&format!("{out}: {e}"))));
            let got = uno_repl::fetch::fetch(&addr, &psk, &stream, &node_pub, from, Duration::from_secs(30), &mut f).unwrap_or_else(|e| die(&format!("fetch: {e}")));
            std::io::Write::flush(&mut f).and_then(|_| f.get_ref().sync_all()).unwrap_or_else(|e| die(&format!("{out}: {e}")));
            eprintln!("{stream}: {} records{} fetched from {addr} ({} KiB); the copy ends at lsn {} {}", got.records, got.seed.map(|l| format!(" after a seed at lsn {l}")).unwrap_or_default(), got.bytes / 1024, got.last, hex(&got.head));
        }
        Some("closed") => {
            let dir = PathBuf::from(arg(&args, "--dir").unwrap_or_else(|| die("--dir is required")));
            let stream = arg(&args, "--stream").unwrap_or_else(|| die("--stream is required"));
            let mut segs = copy::segments(&dir.join(&stream)).unwrap_or_else(|e| die(&e.to_string()));
            segs.pop(); // the open one
            for p in segs {
                println!("{}", p.display());
            }
        }
        Some("history") => history_cmd(&args[1..]),
        _ => {
            eprintln!("usage: uno-repl-recv keygen | psk | serve --dir D --addr A --key-file F [--history] | history status|log|verify|fold --dir D --stream S | status --dir D | verify --dir D --stream S | export --dir D --stream S [--out PATH] [--format batches|copy] | fetch --addr A --key-file F --stream S --out PATH [--from N] | closed --dir D --stream S");
            std::process::exit(2);
        }
    }
}

/// `uno-repl-recv history …`: the history of the spaces of a stream (docs/M6.md), read — and
/// with `fold` written — next to a running keeper or without one.
fn history_cmd(args: &[String]) {
    let dir = PathBuf::from(arg(args, "--dir").unwrap_or_else(|| die("--dir is required")));
    let archive_of = |stream: &str| match arg(args, "--history-dir") {
        Some(h) => DirArchive::new(PathBuf::from(h).join(stream)),
        None => DirArchive::new(history::local_dir(&dir.join(stream))),
    };
    let stream = || {
        let s = arg(args, "--stream").unwrap_or_else(|| die("--stream is required"));
        if !uno_repl::valid_stream(&s) || !dir.join(&s).is_dir() {
            die(&format!("{s}: no such stream in {}", dir.display()));
        }
        s
    };
    let number = |name: &str| arg(args, name).map(|v| v.parse::<u64>().unwrap_or_else(|_| die(&format!("{name} {v}: want a number"))));
    let fail = |e: std::io::Error| -> ! { die(&e.to_string()) };
    match args.first().map(String::as_str) {
        Some("status") => {
            let mut streams: Vec<String> = match arg(args, "--stream") {
                Some(_) => vec![stream()],
                None => std::fs::read_dir(&dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display()))).flatten().filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
            };
            streams.sort();
            for s in streams {
                let st = history::State::read(&dir.join(&s));
                println!("{s}\tcopy folded up to lsn {}{}", st.folded, if st.seed > 0 { format!(" (seed at lsn {} folded)", st.seed) } else { String::new() });
                for (space, objects, first, last, lines) in history::status(&archive_of(&s)).unwrap_or_else(|e| fail(e)) {
                    let forked = if lines > 1 { format!("\tFORKED: {lines} lines") } else { String::new() };
                    println!("{s}\t{space}\tpositions {first}..{last}\t{objects} object(s){forked}");
                }
            }
        }
        Some("log") => {
            let (s, space) = (stream(), arg(args, "--space").unwrap_or_else(|| die("--space is required")));
            let archive = archive_of(&s);
            let view = history::view(&archive, Some(&dir.join(&s)), Some(&space)).unwrap_or_else(|e| fail(e));
            let l = history::log(&view, &space, number("--from").unwrap_or(0), number("--limit").unwrap_or(100) as usize).unwrap_or_else(|e| fail(e));
            println!("{}", history::log_json(&l));
        }
        Some("verify") => {
            let s = stream();
            let archive = archive_of(&s);
            let only = arg(args, "--space");
            let node = match (number("--pos"), arg(args, "--hash")) {
                (Some(p), Some(h)) if only.is_some() => Some((p, unhex::<32>(&h).unwrap_or_else(|| die("--hash: want 64 hex digits")))),
                (None, None) => None,
                _ => die("--pos and --hash go together, with --space"),
            };
            let view = history::view(&archive, Some(&dir.join(&s)), only.as_deref()).unwrap_or_else(|e| fail(e));
            let spaces = match only {
                Some(x) => vec![x],
                None => history::spaces(&view).unwrap_or_else(|e| fail(e)),
            };
            let mut ok = true;
            for space in spaces {
                let v = history::verify(&view, &space, node).unwrap_or_else(|e| fail(e));
                ok &= v["ok"] == true;
                println!("{v}");
            }
            if !ok {
                std::process::exit(1);
            }
        }
        Some("fold") => {
            let s = stream();
            let archive = archive_of(&s);
            let r = match arg(args, "--from") {
                Some(from) => history::fold_other(&dir.join(&s), Path::new(&from), &archive, None),
                None => history::fold_copy(&dir.join(&s), &archive, flag(args, "--open"), None),
            }
            .unwrap_or_else(|e| fail(e));
            println!("{s}: {} entries added from {} records ({} already held, {} unreadable); {} object(s) written, {} bytes; {} gap(s), {} fork(s)", r.entries, r.records, r.known, r.unreadable, r.objects, r.bytes, r.gaps, r.forks);
            for n in &r.notes {
                println!("{s}: {n}");
            }
        }
        _ => die("history: want status, log, verify or fold"),
    }
}

/// `10G`, `512M`, `1024` → bytes.
fn parse_bytes(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, mul) = match v.chars().last()? {
        'K' | 'k' => (&v[..v.len() - 1], 1u64 << 10),
        'M' | 'm' => (&v[..v.len() - 1], 1 << 20),
        'G' | 'g' => (&v[..v.len() - 1], 1 << 30),
        'T' | 't' => (&v[..v.len() - 1], 1 << 40),
        _ => (v, 1),
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mul).filter(|n| *n > 0)
}
