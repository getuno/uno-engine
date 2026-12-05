// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The demo node's boot pack (docs/DEMO_NODE.md §2.2): the apps the node runs without a gateway,
//! built by the production builder, signed with the demo key, and laid out as the manager's ring
//! messages exactly as the broker would pass a gateway's deploy on (`spark_bmsg::frame_to_msgs`).
//! The manager replays them at start through its own `handle`: everything is verified as if a
//! gateway had sent it.
//!
//! `spark-demo-pack <out.pack> <name>=<js|python|wasm>:<file>[@kv] ...`
//!   Rights are the cells', not the code's: every app is in account 1, which
//!   has no KV, no AI, no secrets and no fetch (the image has no fetch PD). `@kv` puts the app in an
//!   account of its own (2, 3, …) granted KV in the Keeper (the wall's pixels) — nobody else's.
//!   `SPARK_DEMO_SIGN_KEY` — the demo signing key (`spark-signer keygen`); `SPARK_BENCH_TARGET` as
//!   for `spark-bench prepare` (the cells' target: `x86_64-unknown-none` for seL4).
//!   Apps named `run-*` get the runner limits (CPU 50 ms, wall 5 s, memory [`RUN_MEM`]).
//!   Every policy names the node's services its app may call (`__UNO_NODE`: none, the wall `kv`)
//!   and its body bound (`__UNO_BODY_MAX`) — audit 4.12 P0-1/P0-2: without them account 1 reached
//!   the Keeper's KV and the node's timers, and every app took 10 MiB bodies. TESTS ONLY: an app named
//!   `run-probe-bare` gets no `__UNO_NODE` at all (abuse-node.py: the manager's default on a node without
//!   a gateway is nothing); demo-img.sh refuses it for the hardware.
//!
//! Pack format: records `MsgHdr` (64 bytes, `to_bytes`) ‖ payload (`len` bytes), each record
//! padded to 8 bytes; the first record is preceded by nothing — a file of 0 bytes is "no pack".
use spark_bmsg::{MsgHdr, Xlate, frame_to_msgs};
use spark_proto::{ArtifactKind, Frame, InvokeLimits};
use std::io::Write;
use std::path::PathBuf;

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("spark-demo-pack: {m}");
    std::process::exit(1);
}

/// The demo's account without rights (runners, www); `@kv` apps get accounts from 2 up.
const TENANT: u64 = 1;
/// Upload chunk, as the gateway's (`remote.rs` CHUNK).
const CHUNK: usize = 256 << 10;
/// A runner's memory: four runs at once (the entry's `runs_max`) with their runtimes leave the
/// 512 MiB pool room for `www` and `wall` (docs/DEMO_NODE.md §2.7; edge `demo::RUN_MEM_MIB`).
const RUN_MEM: u64 = 64 << 20;
/// Bodies: a run's code (the entry's `body_max`), the wall's and `www`'s (the entry's 16 KiB).
const RUN_BODY_MAX: usize = 96 << 10;
const PAGE_BODY_MAX: usize = 16 << 10;
/// The runtime's own footprint on top of the guest's memory (`spark-gw` CELL_RUNTIME_RESERVE).
const CELL_RUNTIME_RESERVE: u64 = 192 << 20;

struct Out {
    f: std::io::BufWriter<std::fs::File>,
    msgs: u64,
    bytes: u64,
}

impl Out {
    fn frame(&mut self, f: Frame) {
        let Xlate::Msgs(ms) = frame_to_msgs(0, f) else { die("a frame the broker would not pass to the manager") };
        for (h, p) in ms {
            let h: MsgHdr = h;
            assert_eq!(h.len as usize, p.len());
            self.f.write_all(&h.to_bytes()).unwrap_or_else(|e| die(e));
            self.f.write_all(&p).unwrap_or_else(|e| die(e));
            let pad = (8 - (spark_bmsg::MSG_HDR + p.len()) % 8) % 8;
            self.f.write_all(&[0u8; 8][..pad]).unwrap_or_else(|e| die(e));
            self.msgs += 1;
            self.bytes += (spark_bmsg::MSG_HDR + p.len() + pad) as u64;
        }
    }

    fn artifact(&mut self, seen: &mut std::collections::BTreeSet<[u8; 32]>, kind: ArtifactKind, bytes: &[u8], envelope: &[u8]) {
        use sha2::Digest;
        let hash: [u8; 32] = sha2::Sha256::digest(bytes).into();
        // the shared runtime once: the manager has it stored for the next app's manifest
        if !seen.insert(hash) {
            self.frame(Frame::Artifact { hash, len: bytes.len() as u64, kind, sig: envelope.to_vec() });
            return;
        }
        self.frame(Frame::Artifact { hash, len: bytes.len() as u64, kind, sig: envelope.to_vec() });
        for (i, c) in bytes.chunks(CHUNK).enumerate() {
            self.frame(Frame::ArtifactChunk { hash, offset: (i * CHUNK) as u64, data: c.to_vec() });
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        die("usage: spark-demo-pack <out.pack> <name>=<js|python|wasm>:<file> ...");
    }
    let key = std::env::var("SPARK_DEMO_SIGN_KEY").map(PathBuf::from).unwrap_or_else(|_| die("SPARK_DEMO_SIGN_KEY: the demo signing key"));
    let mut cfg = spark_builder::BuilderConfig::from_env();
    cfg.target = std::env::var("SPARK_BENCH_TARGET").ok().filter(|t| !t.is_empty());
    cfg.shared_runtime = true;
    let signer = spark_signer::BuildSigner::load(&key).unwrap_or_else(|e| die(e));
    let b = spark_builder::Builder::new(cfg, signer).unwrap_or_else(|e| die(e));
    let file = std::fs::File::create(&args[0]).unwrap_or_else(|e| die(format!("{}: {e}", args[0])));
    let mut out = Out { f: std::io::BufWriter::new(file), msgs: 0, bytes: 0 };
    let mut seen = std::collections::BTreeSet::new();
    let mut tenants = vec![TENANT];
    for (i, spec) in args[1..].iter().enumerate() {
        let (name, rest) = spec.split_once('=').unwrap_or_else(|| die(format!("{spec}: <name>=<kind>:<file>")));
        let (rest, kv) = rest.strip_suffix("@kv").map_or((rest, false), |r| (r, true));
        let tenant = if kv { 1 + *tenants.iter().max().unwrap() } else { TENANT };
        if kv {
            tenants.push(tenant);
        }
        let (kind, path) = rest.split_once(':').unwrap_or_else(|| die(format!("{spec}: <name>=<kind>:<file>")));
        let kind = match kind {
            "js" => spark_builder::SourceKind::Js,
            "python" => spark_builder::SourceKind::Python,
            "wasm" => spark_builder::SourceKind::Wasm,
            k => die(format!("{spec}: kind {k}: js, python or wasm")),
        };
        let source = std::fs::read(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
        let file_name = std::path::Path::new(path).file_name().map(|f| f.to_string_lossy().into_owned());
        // the deploy's number in the manifest's replay check: one boot pack, one version per app
        let built = b
            .build(spark_builder::BuildRequest { account: tenant, name: name.into(), seq: 1, kind, source, file_name, entry: None })
            .unwrap_or_else(|e| die(format!("{name}: {e:?}")));
        let m = &built.manifest;
        let code_kind = if m.component { ArtifactKind::Component } else { ArtifactKind::Module };
        out.artifact(&mut seen, code_kind, &built.cwasm, &built.envelope);
        if m.bundle.is_some() {
            out.artifact(&mut seen, ArtifactKind::Bundle, &built.bundle.to_blob(), &built.envelope);
        }
        let runner = name.starts_with("run-");
        let mem = if runner { RUN_MEM } else { 128u64 << 20 };
        let deploy = 1 + i as u64;
        out.frame(Frame::DeploySigned {
            deploy,
            tenant,
            app: name.as_bytes().to_vec(),
            signed: built.envelope.to_vec(),
            mem_bytes: mem + CELL_RUNTIME_RESERVE,
            max_cells: if runner { 16 } else { 8 },
            warm_max: 2,
            idle_ms: 600_000,
        });
        let limits = if runner { InvokeLimits { cpu_us: 50_000, wall_us: 5_000_000, mem_bytes: mem } } else { InvokeLimits { cpu_us: 200_000, wall_us: 10_000_000, mem_bytes: mem } };
        let mut env = vec![
            (b"__UNO_NODE".to_vec(), if kv { b"kv".to_vec() } else { Vec::new() }),
            (b"__UNO_BODY_MAX".to_vec(), (if runner { RUN_BODY_MAX } else { PAGE_BODY_MAX }).to_string().into_bytes()),
        ];
        if name == "run-probe-bare" {
            env.retain(|(k, _)| k != b"__UNO_NODE");
        }
        out.frame(Frame::EdgePolicy { deploy, serve: true, limits, realtime_ns: 0, env });
        if kv {
            // the Keeper's KV of this account alone: 64 MiB, values up to 64 KiB
            out.frame(Frame::EdgeKv { tenant, bytes: 64 << 20, value_max: 64 << 10, ops_per_call: 64, reads: u64::MAX, writes: u64::MAX });
        }
        eprintln!("[pack] {name}: account {tenant}{}, deploy {deploy},", if kv { " (KV)" } else { "" });
        eprintln!("[pack] {name}: deploy {deploy}, code {} KiB{}, bundle {}", built.cwasm.len() >> 10, if built.runtime.is_some() { " (shared runtime)" } else { "" }, m.bundle.map_or("none".into(), |(_, n)| format!("{n} B")));
        // what the signed manifest names: the same bytes whatever key signs them (`make demo-pack`)
        // and the bundle's bytes with its deploy time (the blob's mtime, bytes 8..16) zeroed: the same
        // for the same sources wherever and whenever they are built
        let hex = |h: &[u8]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let files = m.bundle.map(|_| {
            let mut blob = built.bundle.to_blob();
            blob[8..16].fill(0);
            hex(&<sha2::Sha256 as sha2::Digest>::digest(&blob))
        });
        eprintln!(
            "[pack] {name}: sha256 code {} bundle {} files {}",
            hex(&m.code),
            m.bundle.map_or("none".into(), |(h, _)| hex(&h)),
            files.unwrap_or_else(|| "none".into())
        );
    }
    // the account's grant: no count (the entry limits by address), a high rate
    for tenant in tenants {
        out.frame(Frame::EdgeGrant { tenant, rps: 1000, calls: u64::MAX, now_ns: 0 });
    }
    out.f.flush().unwrap_or_else(|e| die(e));
    eprintln!("[pack] {}: {} messages, {} MiB", args[0], out.msgs, out.bytes >> 20);
}
